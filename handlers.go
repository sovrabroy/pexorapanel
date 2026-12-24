package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type app struct {
	cfg      config
	store    *Store
	admin    *adminRecord
	sessions *sessionStore
	limiter  *loginLimiter
	testEUID *int // tests only: pretend to be root for apply paths
	procsMu  sync.Mutex
	procs    map[string]*exec.Cmd
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	return true
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// auth wraps a handler: requires a valid session; mutating methods also
// require the X-CSRF-Token header matching the session.
func (a *app) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := a.sessionOf(r)
		if sess == nil {
			writeError(w, http.StatusUnauthorized, "login required")
			return
		}
		if mode := panelModeOf(r); mode != "combined" && sess.Role != mode {
			writeError(w, http.StatusForbidden,
				"this account belongs to the "+sess.Role+" panel — please sign in there")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if r.Header.Get("X-CSRF-Token") != sess.CSRF {
				writeError(w, http.StatusForbidden, "invalid CSRF token")
				return
			}
		}
		next(w, r)
	}
}

func (a *app) sessionOf(r *http.Request) *session {
	cookie, _ := r.Cookie(sessionCookieName(panelModeOf(r)))
	if cookie == nil {
		return nil
	}
	return a.sessions.get(cookie.Value)
}

func (a *app) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "version": version})
}

func (a *app) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !a.limiter.allowed(ip) {
		writeError(w, http.StatusTooManyRequests, "too many failed logins, wait 5 minutes")
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTP     string `json:"totp"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	role := ""
	if body.Username == a.admin.Username {
		if verifyPassword(a.admin, body.Password) {
			role = "admin"
		}
	} else if u := a.store.getUser(body.Username); u != nil && verifyPanelPassword(u, body.Password) {
		if u.Status == "suspended" {
			a.limiter.recordFailure(ip)
			writeError(w, http.StatusForbidden,
				"your account is suspended — please contact your hosting provider")
			return
		}
		role = "user"
	}
	if role == "" {
		a.limiter.recordFailure(ip)
		writeError(w, http.StatusUnauthorized, "wrong username or password")
		return
	}
	if mode := panelModeOf(r); mode != "combined" && role != mode {
		a.limiter.recordFailure(ip)
		if role == "admin" {
			writeError(w, http.StatusForbidden,
				"this is the user panel — admin accounts sign in on the admin port (2087)")
		} else {
			writeError(w, http.StatusForbidden,
				"this is the admin panel — user accounts sign in on the user port (2083)")
		}
		return
	}
	if ok, required := a.checkSecondFactor(body.Username, body.TOTP); required && !ok {
		a.limiter.recordFailure(ip)
		if body.TOTP == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false,
				"totpRequired": true, "error": "two-factor code required"})
		} else {
			writeError(w, http.StatusUnauthorized, "wrong two-factor code")
		}
		return
	}
	a.limiter.reset(ip)
	a.audit(body.Username, role, "login", body.Username, "", ip)
	token, sess, err := a.sessions.create(body.Username, role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create session")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName(panelModeOf(r)), Value: token, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: a.cfg.cookieSecure, MaxAge: 12 * 3600,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": body.Username, "role": role, "csrf": sess.CSRF})
}

func (a *app) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookieName(panelModeOf(r))); err == nil {
		a.sessions.delete(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName(panelModeOf(r)), Value: "", Path: "/", HttpOnly: true, MaxAge: -1})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *app) handleMe(w http.ResponseWriter, r *http.Request) {
	sess := a.sessionOf(r)
	p := a.principal(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "username": sess.Username, "role": p.Role, "csrf": sess.CSRF,
		"version": version, "terminalEnabled": a.cfg.terminalEnabled,
		"panelTLS": a.cfg.tlsEnabled, "panel": panelModeOf(r),
	})
}

func (a *app) handleDashboard(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	sites := a.visibleWebsites(r)
	active, suspended := 0, 0
	for _, s := range sites {
		if s.Status == "active" {
			active++
		} else {
			suspended++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"metrics": readMetrics(a.cfg.dataDir),
		"counts": map[string]any{
			"websites": len(sites), "active": active, "suspended": suspended,
		},
		"username": p.Username,
		"role":     p.Role,
		"dataDir":  a.cfg.dataDir,
		"usage":    a.usageFor(p.Username),
	})
}

// --- Websites ---

func (a *app) handleListWebsites(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "websites": a.visibleWebsites(r)})
}

func (a *app) handleCreateWebsite(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var body struct {
		Domain     string `json:"domain"`
		PHPVersion string `json:"phpVersion"`
		Owner      string `json:"owner"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	owner, err := a.resolveOwner(p, body.Owner)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := a.checkDiskLimit(owner); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	if err := a.checkCountLimit(owner, "websites"); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	domain, err := validateDomain(body.Domain)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.PHPVersion == "" {
		body.PHPVersion = "8.3"
	}
	if !allowedPHPVersions[body.PHPVersion] {
		writeError(w, http.StatusBadRequest, "PHP version must be 8.1, 8.2, 8.3 or 8.4")
		return
	}
	site, err := newWebsite(domain, body.PHPVersion)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	site.Owner = owner
	docRoot := a.store.docRoot(site)
	if err := os.MkdirAll(docRoot, 0o755); err != nil {
		writeError(w, http.StatusInternalServerError, "could not create document root: "+err.Error())
		return
	}
	indexPath := filepath.Join(docRoot, "index.html")
	if _, err := os.Stat(indexPath); os.IsNotExist(err) {
		placeholder := fmt.Sprintf("<!doctype html><title>%s</title><h1>%s</h1><p>Site created by PexoraPanel. Upload your files to public_html.</p>\n", domain, domain)
		os.WriteFile(indexPath, []byte(placeholder), 0o644)
	}
	if err := a.store.addWebsite(site); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	poolStatus, poolMsg := a.writePoolConfig(site)
	if fresh := a.store.getWebsite(site.ID); fresh != nil {
		site = fresh
	}
	vhostPath := filepath.Join(a.cfg.dataDir, "nginx", domain+".conf")
	nginxApplied, nginxMsg := a.regenerateVhost(site)
	a.ensureZone(site)
	a.audit(p.Username, p.Role, "website.create", domain, "owner "+owner, clientIP(r))
	resp := map[string]any{"ok": true, "website": site, "docRoot": docRoot, "vhost": vhostPath,
		"nginxApplied": nginxApplied, "nginxMessage": nginxMsg,
		"poolStatus": poolStatus, "poolMessage": poolMsg, "poolSocket": poolSocketPath(site)}
	writeJSON(w, http.StatusCreated, resp)
}

// applyNginxVhost copies the vhost into the system nginx dir and reloads
// only if `nginx -t` passes. Only called when --apply-nginx is set.
func (a *app) applyNginxVhost(domain, vhost string) (bool, string) {
	dest := filepath.Join(a.cfg.nginxDir, domain+".conf")
	if err := os.WriteFile(dest, []byte(vhost), 0o644); err != nil {
		return false, "could not write to " + dest + ": " + err.Error()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "nginx", "-t").CombinedOutput(); err != nil {
		return false, "vhost copied but nginx -t failed (not reloaded): " + strings.TrimSpace(string(out))
	}
	if out, err := exec.CommandContext(ctx, "systemctl", "reload", "nginx").CombinedOutput(); err != nil {
		return false, "nginx config valid but reload failed: " + strings.TrimSpace(string(out))
	}
	return true, "vhost applied and nginx reloaded"
}

func (a *app) handleUpdateWebsite(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if a.websiteFor(r, id) == nil {
		writeError(w, http.StatusNotFound, "website not found")
		return
	}
	var body struct {
		Status      *string      `json:"status"`
		PHPVersion  *string      `json:"phpVersion"`
		PHPSettings *PHPSettings `json:"phpSettings"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	site, err := a.store.updateWebsite(id, func(s *Website) error {
		if body.Status != nil {
			if *body.Status != "active" && *body.Status != "suspended" {
				return fmt.Errorf("status must be active or suspended")
			}
			s.Status = *body.Status
		}
		if body.PHPVersion != nil {
			if !allowedPHPVersions[*body.PHPVersion] {
				return fmt.Errorf("PHP version must be 8.1, 8.2, 8.3 or 8.4")
			}
			s.PHPVersion = *body.PHPVersion
		}
		if body.PHPSettings != nil {
			if err := body.PHPSettings.validate(); err != nil {
				return err
			}
			s.PHPSettings = *body.PHPSettings
		}
		return nil
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Regenerate pool + vhost so PHP version/settings changes land on disk.
	poolMsg, vhostMsg := a.writePoolAndVhost(site)
	if fresh := a.store.getWebsite(site.ID); fresh != nil {
		site = fresh
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "website": site,
		"poolMessage": poolMsg, "nginxMessage": vhostMsg})
}

func (a *app) handleDeleteWebsite(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if a.websiteFor(r, id) == nil {
		writeError(w, http.StatusNotFound, "website not found")
		return
	}
	site, err := a.store.deleteWebsite(id)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	os.Remove(filepath.Join(a.cfg.dataDir, "nginx", site.Domain+".conf"))
	a.removePoolConfig(site)
	deletedFiles := false
	if r.URL.Query().Get("deleteFiles") == "true" {
		if err := os.RemoveAll(a.store.siteDir(site)); err == nil {
			deletedFiles = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": site.Domain, "filesDeleted": deletedFiles})
}

func (a *app) handleInstallWordPress(w http.ResponseWriter, r *http.Request) {
	site := a.websiteFor(r, r.PathValue("id"))
	if site == nil {
		writeError(w, http.StatusNotFound, "website not found")
		return
	}
	docRoot := a.store.docRoot(site)
	if _, err := os.Stat(filepath.Join(docRoot, "wp-config.php")); err == nil {
		writeError(w, http.StatusConflict, "WordPress already appears installed (wp-config.php exists)")
		return
	}
	if _, err := os.Stat(filepath.Join(docRoot, "index.php")); err == nil {
		writeError(w, http.StatusConflict, "index.php already exists in document root; refusing to overwrite")
		return
	}
	var wpBody struct {
		CreateDatabase bool `json:"createDatabase"`
	}
	if r.ContentLength > 0 {
		json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&wpBody) // optional body
	}
	ctx, cancel := context.WithTimeout(r.Context(), 300*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://wordpress.org/latest.tar.gz", nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		writeError(w, http.StatusBadGateway, "could not download WordPress from wordpress.org: "+err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("wordpress.org returned HTTP %d", resp.StatusCode))
		return
	}
	files, err := extractTarGz(io.LimitReader(resp.Body, 200<<20), docRoot, "wordpress/", 500<<20)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "WordPress extract failed: "+err.Error())
		return
	}
	if files == 0 {
		writeError(w, http.StatusInternalServerError, "WordPress archive contained no files")
		return
	}
	// Remove the placeholder index.html so WordPress index.php wins.
	os.Remove(filepath.Join(docRoot, "index.html"))
	result := map[string]any{"ok": true, "files": files, "databaseCreated": false}
	if wpBody.CreateDatabase {
		creds, err := a.provisionWordPressDB(r.Context(), site)
		if err != nil {
			// Honest partial failure: files are in, database is not.
			result["warning"] = "WordPress files installed (" + fmt.Sprint(files) +
				" files), but database setup FAILED: " + err.Error() +
				" — create a database in the Databases screen and finish setup in the browser."
			result["message"] = result["warning"]
			writeJSON(w, http.StatusOK, result)
			return
		}
		result["databaseCreated"] = true
		result["database"] = creds
		result["message"] = "WordPress files + database installed and wp-config.php written. Open the site to finish wp-admin setup. Save the database password shown — it will not be shown again."
		writeJSON(w, http.StatusOK, result)
		return
	}
	result["message"] = "WordPress files installed. Create a database in the Databases screen (or re-run with auto-database) and open the site to finish wp-admin setup."
	writeJSON(w, http.StatusOK, result)
}

// --- File Manager ---

func (a *app) siteFromQuery(w http.ResponseWriter, r *http.Request) (*Website, string, bool) {
	site := a.websiteFor(r, r.URL.Query().Get("site"))
	if site == nil {
		writeError(w, http.StatusNotFound, "website not found")
		return nil, "", false
	}
	return site, a.store.docRoot(site), true
}

func (a *app) handleListFiles(w http.ResponseWriter, r *http.Request) {
	_, docRoot, ok := a.siteFromQuery(w, r)
	if !ok {
		return
	}
	rel := r.URL.Query().Get("path")
	entries, err := listFiles(docRoot, rel)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": rel, "entries": entries})
}

const maxUploadBytes = 50 << 20 // 50 MB

func (a *app) handleUploadFile(w http.ResponseWriter, r *http.Request) {
	site, docRoot, ok := a.siteFromQuery(w, r)
	if ok {
		if err := a.checkDiskLimit(site.Owner); err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
	}
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes+(1<<20))
	if err := r.ParseMultipartForm(maxUploadBytes); err != nil {
		writeError(w, http.StatusBadRequest, "upload failed (max 50 MB): "+err.Error())
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "no file in upload")
		return
	}
	defer file.Close()
	name := filepath.Base(header.Filename)
	if name == "." || name == "/" || name == "" {
		writeError(w, http.StatusBadRequest, "invalid file name")
		return
	}
	dir, err := safeJoin(docRoot, r.URL.Query().Get("path"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	dest, err := safeJoin(docRoot, filepath.Join(r.URL.Query().Get("path"), name))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	written, copyErr := io.Copy(out, io.LimitReader(file, maxUploadBytes))
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil {
		writeError(w, http.StatusInternalServerError, "could not save uploaded file")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "name": name, "size": written})
}

func (a *app) handleDownloadFile(w http.ResponseWriter, r *http.Request) {
	_, docRoot, ok := a.siteFromQuery(w, r)
	if !ok {
		return
	}
	target, err := safeJoin(docRoot, r.URL.Query().Get("path"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	info, err := os.Stat(target)
	if err != nil || info.IsDir() {
		writeError(w, http.StatusNotFound, "file not found")
		return
	}
	w.Header().Set("Content-Disposition", "attachment; filename=\""+filepath.Base(target)+"\"")
	http.ServeFile(w, r, target)
}

// --- File editor (v1.1): read/write text files up to 16 MB ---

const maxEditBytes = 16 << 20

func (a *app) handleReadFileContent(w http.ResponseWriter, r *http.Request) {
	_, docRoot, ok := a.siteFromQuery(w, r)
	if !ok {
		return
	}
	target, err := safeJoin(docRoot, r.URL.Query().Get("path"))
	if err != nil || target == docRoot {
		writeError(w, http.StatusBadRequest, "invalid file path")
		return
	}
	info, err := os.Stat(target)
	if err != nil || info.IsDir() {
		writeError(w, http.StatusNotFound, "file not found")
		return
	}
	if info.Size() > maxEditBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "file is larger than 16 MB — download it to edit")
		return
	}
	data, err := os.ReadFile(target)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if bytes.Contains(data, []byte{0}) {
		writeError(w, http.StatusUnsupportedMediaType, "binary file — cannot edit in the panel")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "path": r.URL.Query().Get("path"),
		"content": string(data), "size": info.Size(),
		"modTime": info.ModTime().UTC().Format(time.RFC3339),
	})
}

func (a *app) handleWriteFileContent(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Site    string `json:"site"`
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<20)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(body.Content) > maxEditBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "content is larger than 16 MB")
		return
	}
	site := a.websiteFor(r, body.Site)
	if site == nil {
		writeError(w, http.StatusNotFound, "website not found")
		return
	}
	docRoot := a.store.docRoot(site)
	target, err := safeJoin(docRoot, body.Path)
	if err != nil || target == docRoot {
		writeError(w, http.StatusBadRequest, "invalid file path")
		return
	}
	info, err := os.Stat(target)
	if err != nil || info.IsDir() {
		writeError(w, http.StatusNotFound, "file not found")
		return
	}
	// Atomic save: write temp in same dir, keep original permissions.
	tmp, err := os.CreateTemp(filepath.Dir(target), ".pexora-edit-*")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	tmpName := tmp.Name()
	if _, err := tmp.WriteString(body.Content); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := os.Rename(tmpName, target); err != nil {
		os.Remove(tmpName)
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	p := a.principal(r)
	a.audit(p.Username, p.Role, "file.edit", site.Domain, body.Path, clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": body.Path, "size": len(body.Content)})
}

func (a *app) handleRenameFile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Site    string `json:"site"`
		Path    string `json:"path"`
		NewName string `json:"newName"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	site := a.websiteFor(r, body.Site)
	if site == nil {
		writeError(w, http.StatusNotFound, "website not found")
		return
	}
	if body.NewName != filepath.Base(body.NewName) || body.NewName == "" || body.NewName == "." {
		writeError(w, http.StatusBadRequest, "new name must be a plain file name")
		return
	}
	docRoot := a.store.docRoot(site)
	src, err := safeJoin(docRoot, body.Path)
	if err != nil || src == docRoot {
		writeError(w, http.StatusBadRequest, "invalid source path")
		return
	}
	dst, err := safeJoin(docRoot, filepath.Join(filepath.Dir(body.Path), body.NewName))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := os.Stat(dst); err == nil {
		writeError(w, http.StatusConflict, "a file with that name already exists")
		return
	}
	if err := os.Rename(src, dst); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *app) handleDeleteFile(w http.ResponseWriter, r *http.Request) {
	_, docRoot, ok := a.siteFromQuery(w, r)
	if !ok {
		return
	}
	target, err := safeJoin(docRoot, r.URL.Query().Get("path"))
	if err != nil || target == docRoot {
		writeError(w, http.StatusBadRequest, "refusing to delete the document root itself")
		return
	}
	if err := os.RemoveAll(target); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Backups ---

func (a *app) backupsDir() string { return filepath.Join(a.cfg.dataDir, "backups") }

func (a *app) handleCreateBackup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SiteID string `json:"siteId"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	site := a.websiteFor(r, body.SiteID)
	if site == nil {
		writeError(w, http.StatusNotFound, "website not found")
		return
	}
	if err := a.checkDiskLimit(site.Owner); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	name, size, err := createBackup(a.store.docRoot(site), a.backupsDir(), site.Domain)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "backup failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "name": name, "size": size})
}

// backupOwnerDomain extracts the domain a backup file belongs to.
func (a *app) backupVisible(r *http.Request, name string) bool {
	p := a.principal(r)
	if p.isAdmin() {
		return true
	}
	for _, s := range a.store.listWebsites() {
		if strings.HasPrefix(name, s.Domain+"-") {
			return a.owns(p, s.Owner)
		}
	}
	return false // unknown domain = admin only
}

func (a *app) handleListBackups(w http.ResponseWriter, r *http.Request) {
	backups, err := listBackups(a.backupsDir())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ownerFilter := ""
	if a.principal(r).isAdmin() {
		ownerFilter = r.URL.Query().Get("owner")
	}
	visible := []backupEntry{}
	for _, b := range backups {
		if !a.backupVisible(r, b.Name) {
			continue
		}
		if ownerFilter != "" {
			match := false
			for _, s := range a.store.listWebsites() {
				if s.Owner == ownerFilter && strings.HasPrefix(b.Name, s.Domain+"-") {
					match = true
				}
			}
			if !match {
				continue
			}
		}
		visible = append(visible, b)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "backups": visible})
}

func (a *app) handleDownloadBackup(w http.ResponseWriter, r *http.Request) {
	if !a.backupVisible(r, r.URL.Query().Get("name")) {
		writeError(w, http.StatusNotFound, "backup not found")
		return
	}
	path, err := backupPath(a.backupsDir(), r.URL.Query().Get("name"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := os.Stat(path); err != nil {
		writeError(w, http.StatusNotFound, "backup not found")
		return
	}
	w.Header().Set("Content-Disposition", "attachment; filename=\""+filepath.Base(path)+"\"")
	http.ServeFile(w, r, path)
}

func (a *app) handleDeleteBackup(w http.ResponseWriter, r *http.Request) {
	if !a.backupVisible(r, r.URL.Query().Get("name")) {
		writeError(w, http.StatusNotFound, "backup not found")
		return
	}
	path, err := backupPath(a.backupsDir(), r.URL.Query().Get("name"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := os.Remove(path); err != nil {
		writeError(w, http.StatusNotFound, "backup not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *app) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name   string `json:"name"`
		SiteID string `json:"siteId"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	site := a.websiteFor(r, body.SiteID)
	if site == nil {
		writeError(w, http.StatusNotFound, "website not found")
		return
	}
	if !a.backupVisible(r, body.Name) {
		writeError(w, http.StatusNotFound, "backup not found")
		return
	}
	path, err := backupPath(a.backupsDir(), body.Name)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	f, err := os.Open(path)
	if err != nil {
		writeError(w, http.StatusNotFound, "backup not found")
		return
	}
	defer f.Close()
	files, err := extractTarGz(f, a.store.docRoot(site), "", 1<<30)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "restore failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "files": files})
}

// --- Services + terminal ---

// Service groups: aliases per distro (Alma/Ubuntu, Remi/ondrej PHP).
// Only the first installed alias per group is shown, so the list never
// shows "not installed" duplicates for the same service.
var knownServices = [][]string{
	{"nginx"}, {"mariadb"}, {"redis", "redis-server"},
	{"php-fpm"}, {"php81-php-fpm", "php8.1-fpm"}, {"php82-php-fpm", "php8.2-fpm"},
	{"php83-php-fpm", "php8.3-fpm"}, {"php84-php-fpm", "php8.4-fpm"},
	{"postfix"}, {"dovecot"}, {"opendkim"}, {"named", "bind9"},
	{"vsftpd"}, {"clamav-freshclam", "clamav-daemon"},
	{"sshd", "ssh"}, {"crond", "cron"},
}

func (a *app) handleServices(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "available": false,
			"message": "systemctl not found on this system — service status is not available here", "services": []any{}})
		return
	}
	type svc struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	}
	out := []svc{}
	for _, group := range knownServices {
		for _, name := range group {
			ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			raw, _ := exec.CommandContext(ctx, "systemctl", "is-active", name).Output()
			cancel()
			status := strings.TrimSpace(string(raw))
			if status == "" {
				status = "unknown"
			}
			if status == "inactive" {
				// Distinguish "not installed" from stopped where possible.
				ctx2, cancel2 := context.WithTimeout(r.Context(), 3*time.Second)
				loadState, _ := exec.CommandContext(ctx2, "systemctl", "show", "-p", "LoadState", "--value", name).Output()
				cancel2()
				if strings.TrimSpace(string(loadState)) == "not-found" {
					status = "not installed"
				}
			}
			if status == "not installed" && name != group[len(group)-1] {
				continue // try next alias
			}
			out = append(out, svc{Name: name, Status: status})
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "available": true, "services": out})
}

// Terminal (v1.1): a real shell for the admin, like WHM Terminal.
// Admin role only, and in split mode only reachable on the admin port
// (2087) because user sessions cannot exist there. Commands run as the
// panel service user (unprivileged), 30s timeout, output capped, every
// command audit-logged. Disable with PEXORA_TERMINAL=0.
func (a *app) handleTerminal(w http.ResponseWriter, r *http.Request) {
	p, ok := a.requireAdmin(w, r)
	if !ok {
		return
	}
	if !a.cfg.terminalEnabled {
		writeError(w, http.StatusForbidden, "terminal is disabled (set PEXORA_TERMINAL=1 in the panel env and restart)")
		return
	}
	var body struct {
		Command string `json:"command"`
		Cwd     string `json:"cwd"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	cmdLine := strings.TrimSpace(body.Command)
	if cmdLine == "" {
		writeError(w, http.StatusBadRequest, "empty command")
		return
	}
	if len(cmdLine) > 4000 {
		writeError(w, http.StatusBadRequest, "command too long")
		return
	}
	cwd := body.Cwd
	if cwd == "" || !filepath.IsAbs(cwd) {
		cwd = a.cfg.dataDir
	}
	if info, err := os.Stat(cwd); err != nil || !info.IsDir() {
		cwd = a.cfg.dataDir
	}
	// Track `cd` so the terminal feels stateful between commands.
	if cmdLine == "cd" || strings.HasPrefix(cmdLine, "cd ") {
		dest := strings.TrimSpace(strings.TrimPrefix(cmdLine, "cd"))
		if dest == "" || dest == "~" {
			dest = a.cfg.dataDir
		}
		if !filepath.IsAbs(dest) {
			dest = filepath.Join(cwd, dest)
		}
		dest = filepath.Clean(dest)
		if info, err := os.Stat(dest); err == nil && info.IsDir() {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": "", "cwd": dest, "exitCode": 0})
		} else {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true,
				"output": "cd: no such directory: " + dest + "\n", "cwd": cwd, "exitCode": 1})
		}
		return
	}
	a.audit(p.Username, p.Role, "terminal", cwd, cmdLine, clientIP(r))
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/bash", "-c", cmdLine)
	cmd.Dir = cwd
	cmd.Env = append(os.Environ(), "TERM=dumb", "HOME="+a.cfg.dataDir)
	out, err := cmd.CombinedOutput()
	exitCode := 0
	if err != nil {
		if ee, isExit := err.(*exec.ExitError); isExit {
			exitCode = ee.ExitCode()
		} else if ctx.Err() == context.DeadlineExceeded {
			out = append(out, []byte("\n[command timed out after 30s]\n")...)
			exitCode = 124
		} else {
			exitCode = 1
			if len(out) == 0 {
				out = []byte(err.Error() + "\n")
			}
		}
	}
	const maxOut = 256 << 10
	if len(out) > maxOut {
		out = append(out[:maxOut], []byte("\n[output truncated]\n")...)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "output": string(out), "cwd": cwd, "exitCode": exitCode,
	})
}

// handleRestartService restarts one whitelisted service (WHM Restart Services).
func (a *app) handleRestartService(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	name := r.PathValue("name")
	allowed := false
	for _, group := range knownServices {
		for _, n := range group {
			if n == name {
				allowed = true
			}
		}
	}
	if !allowed {
		writeError(w, http.StatusBadRequest, "unknown service")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "restart", name).CombinedOutput()
	if err != nil {
		writeError(w, http.StatusBadGateway, "restart "+name+" failed: "+strings.TrimSpace(string(out)))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": name + " restarted"})
}
