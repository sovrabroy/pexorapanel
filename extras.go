package main

// v1.0 remaining features: staging, FTP, TOTP 2FA, bandwidth accounting,
// redirects / error pages / directory privacy / IP blocker, audit log,
// notifications, update check, scheduled backups.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------- Site extras in vhost ----------

func renderSiteExtras(w *Website, docRoot string) string {
	var b strings.Builder
	if len(w.IPRules) > 0 {
		hasAllow := false
		for _, r := range w.IPRules {
			fmt.Fprintf(&b, "    %s %s;\n", r.Action, r.IP)
			if r.Action == "allow" {
				hasAllow = true
			}
		}
		if hasAllow {
			b.WriteString("    deny all;\n")
		}
	}
	for code := range w.ErrorPages {
		fmt.Fprintf(&b, "    error_page %s /pexora-error-%s.html;\n", code, code)
	}
	for _, r := range w.Redirects {
		fmt.Fprintf(&b, "    location = %s { return %d %s; }\n", r.Source, r.Code, r.Target)
	}
	if w.DirPrivacy != nil && w.DirPrivacy.Enabled {
		htpasswd := filepath.Join(filepath.Dir(docRoot), ".htpasswd")
		fmt.Fprintf(&b, `    location %s {
        auth_basic "Protected area";
        auth_basic_user_file %s;
        try_files $uri $uri/ =404;
        location ~ \.php$ {
            include fastcgi_params;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_pass unix:%s;
        }
    }
`, w.DirPrivacy.Path, htpasswd, poolSocketPath(w))
	}
	return b.String()
}

var redirectSourceRe = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)

func (a *app) handleSiteExtras(w http.ResponseWriter, r *http.Request) {
	site := a.websiteFor(r, r.PathValue("id"))
	if site == nil {
		writeError(w, 404, "website not found")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "website": site})
}

func (a *app) updateSiteExtras(r *http.Request, site *Website, mutate func(*Website) error) (*Website, string, error) {
	updated, err := a.store.updateWebsite(site.ID, mutate)
	if err != nil {
		return nil, "", err
	}
	// htpasswd file for directory privacy
	if updated.DirPrivacy != nil && updated.DirPrivacy.Enabled {
		path := filepath.Join(a.store.siteDir(updated), ".htpasswd")
		os.WriteFile(path, []byte(updated.DirPrivacy.Username+":"+updated.DirPrivacy.Hash+"\n"), 0o640)
	}
	_, msg := a.regenerateVhost(updated)
	return updated, msg, nil
}

func (a *app) handleAddRedirect(w http.ResponseWriter, r *http.Request) {
	site := a.websiteFor(r, r.PathValue("id"))
	if site == nil {
		writeError(w, 404, "website not found")
		return
	}
	var body RedirectRule
	if !decodeJSON(w, r, &body) {
		return
	}
	if !redirectSourceRe.MatchString(body.Source) || strings.Contains(body.Source, "..") {
		writeError(w, 400, "source must be a path like /old-page")
		return
	}
	if !(strings.HasPrefix(body.Target, "https://") || strings.HasPrefix(body.Target, "http://") ||
		redirectSourceRe.MatchString(body.Target)) || strings.ContainsAny(body.Target, " \n\r;{}") {
		writeError(w, 400, "target must be a full URL or a path")
		return
	}
	if body.Code == 0 {
		body.Code = 301
	}
	if body.Code != 301 && body.Code != 302 {
		writeError(w, 400, "code must be 301 or 302")
		return
	}
	body.ID, _ = randomToken(6)
	body.CreatedAt = nowUTC()
	updated, msg, err := a.updateSiteExtras(r, site, func(s *Website) error {
		for _, e := range s.Redirects {
			if e.Source == body.Source {
				return fmt.Errorf("redirect for %s already exists", body.Source)
			}
		}
		s.Redirects = append(s.Redirects, body)
		return nil
	})
	if err != nil {
		writeError(w, 409, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "website": updated, "message": msg})
}

func (a *app) handleDeleteRedirect(w http.ResponseWriter, r *http.Request) {
	site := a.websiteFor(r, r.PathValue("id"))
	if site == nil {
		writeError(w, 404, "website not found")
		return
	}
	id := r.PathValue("rid")
	updated, msg, err := a.updateSiteExtras(r, site, func(s *Website) error {
		kept := s.Redirects[:0]
		found := false
		for _, e := range s.Redirects {
			if e.ID == id {
				found = true
				continue
			}
			kept = append(kept, e)
		}
		if !found {
			return fmt.Errorf("redirect not found")
		}
		s.Redirects = kept
		return nil
	})
	if err != nil {
		writeError(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "website": updated, "message": msg})
}

func (a *app) handleErrorPage(w http.ResponseWriter, r *http.Request) {
	site := a.websiteFor(r, r.PathValue("id"))
	if site == nil {
		writeError(w, 404, "website not found")
		return
	}
	var body struct {
		Code string `json:"code"`
		HTML string `json:"html"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Code != "404" && body.Code != "500" && body.Code != "403" {
		writeError(w, 400, "code must be 403, 404 or 500")
		return
	}
	if len(body.HTML) > 200*1024 {
		writeError(w, 400, "error page HTML too large (max 200 KB)")
		return
	}
	path := filepath.Join(a.store.docRoot(site), "pexora-error-"+body.Code+".html")
	if body.HTML == "" {
		os.Remove(path)
	} else if err := os.WriteFile(path, []byte(body.HTML), 0o644); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	updated, msg, err := a.updateSiteExtras(r, site, func(s *Website) error {
		if s.ErrorPages == nil {
			s.ErrorPages = map[string]string{}
		}
		if body.HTML == "" {
			delete(s.ErrorPages, body.Code)
		} else {
			s.ErrorPages[body.Code] = body.HTML
		}
		return nil
	})
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "website": updated, "message": msg})
}

// apr1 / sha512-crypt via openssl, fallback {SHA} base64 (nginx supports).
func hashBasicAuthPassword(password string) (string, error) {
	if len(password) < 8 {
		return "", fmt.Errorf("password must be at least 8 characters")
	}
	if path, err := exec.LookPath("openssl"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, "passwd", "-apr1", "-stdin")
		cmd.Stdin = strings.NewReader(password + "\n")
		var out bytes.Buffer
		cmd.Stdout = &out
		if cmd.Run() == nil {
			line := strings.TrimSpace(out.String())
			if strings.HasPrefix(line, "$apr1$") {
				return line, nil
			}
		}
	}
	sum := sha1.Sum([]byte(password))
	return "{SHA}" + base64.StdEncoding.EncodeToString(sum[:]), nil
}

func (a *app) handleDirPrivacy(w http.ResponseWriter, r *http.Request) {
	site := a.websiteFor(r, r.PathValue("id"))
	if site == nil {
		writeError(w, 404, "website not found")
		return
	}
	var body struct {
		Path     string `json:"path"`
		Username string `json:"username"`
		Password string `json:"password"`
		Enabled  bool   `json:"enabled"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if !body.Enabled {
		updated, msg, _ := a.updateSiteExtras(r, site, func(s *Website) error {
			s.DirPrivacy = nil
			return nil
		})
		writeJSON(w, 200, map[string]any{"ok": true, "website": updated, "message": "directory privacy disabled. " + msg})
		return
	}
	if !redirectSourceRe.MatchString(body.Path) || body.Path == "/" {
		writeError(w, 400, "path must be like /admin (not /)")
		return
	}
	if !strings.HasSuffix(body.Path, "/") {
		body.Path += "/"
	}
	if !regexp.MustCompile(`^[A-Za-z0-9._-]{2,32}$`).MatchString(body.Username) {
		writeError(w, 400, "invalid username")
		return
	}
	hash, err := hashBasicAuthPassword(body.Password)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	updated, msg, err := a.updateSiteExtras(r, site, func(s *Website) error {
		s.DirPrivacy = &DirPrivacy{Path: body.Path, Username: body.Username, Hash: hash, Enabled: true}
		return nil
	})
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	p := a.principal(r)
	a.audit(p.Username, p.Role, "site.dirprivacy", site.Domain, body.Path, clientIP(r))
	writeJSON(w, 200, map[string]any{"ok": true, "website": updated, "message": msg})
}

func (a *app) handleIPRules(w http.ResponseWriter, r *http.Request) {
	site := a.websiteFor(r, r.PathValue("id"))
	if site == nil {
		writeError(w, 404, "website not found")
		return
	}
	if r.Method == http.MethodDelete {
		id := r.PathValue("rid")
		updated, msg, err := a.updateSiteExtras(r, site, func(s *Website) error {
			kept := s.IPRules[:0]
			found := false
			for _, e := range s.IPRules {
				if e.ID == id {
					found = true
					continue
				}
				kept = append(kept, e)
			}
			if !found {
				return fmt.Errorf("rule not found")
			}
			s.IPRules = kept
			return nil
		})
		if err != nil {
			writeError(w, 404, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "website": updated, "message": msg})
		return
	}
	var body IPRule
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Action != "allow" && body.Action != "deny" {
		writeError(w, 400, "action must be allow or deny")
		return
	}
	if net.ParseIP(body.IP) == nil {
		if _, _, err := net.ParseCIDR(body.IP); err != nil {
			writeError(w, 400, "IP must be an address or CIDR like 203.0.113.0/24")
			return
		}
	}
	body.ID, _ = randomToken(6)
	updated, msg, err := a.updateSiteExtras(r, site, func(s *Website) error {
		s.IPRules = append(s.IPRules, body)
		return nil
	})
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "website": updated, "message": msg})
}

// ---------- Staging ----------

func (a *app) handleCreateStaging(w http.ResponseWriter, r *http.Request) {
	site := a.websiteFor(r, r.PathValue("id"))
	if site == nil {
		writeError(w, 404, "website not found")
		return
	}
	var body struct {
		Subdomain string `json:"subdomain"`
		CloneDB   bool   `json:"cloneDb"`
	}
	if r.ContentLength > 0 {
		json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	}
	stagingDomain := body.Subdomain
	if stagingDomain == "" {
		stagingDomain = "staging." + site.Domain
	}
	d, err := validateDomain(stagingDomain)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	staging, created, err := a.ensureWebsiteRecord(site.Owner, d, site.PHPVersion)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	if !created {
		writeError(w, 409, "staging domain "+d+" already exists — delete it first or choose another")
		return
	}
	os.Remove(filepath.Join(a.store.docRoot(staging), "index.html"))
	n, err := copyTree(a.store.docRoot(site), a.store.docRoot(staging))
	if err != nil {
		writeError(w, 500, "file copy failed: "+err.Error())
		return
	}
	dbMsg := "database not cloned (not requested)"
	if body.CloneDB {
		dbMsg = a.cloneWordPressDB(r.Context(), site, staging)
	}
	// wp-config URL/domain rewrite (files only; DB siteurl note in message)
	cfgPath := filepath.Join(a.store.docRoot(staging), "wp-config.php")
	if data, err := os.ReadFile(cfgPath); err == nil {
		s := strings.ReplaceAll(string(data), site.Domain, d)
		os.WriteFile(cfgPath, []byte(s), 0o640)
		dbMsg += " wp-config domain rewritten to " + d + "; if WordPress still redirects, update siteurl/home in wp-admin or with WP-CLI search-replace."
	}
	updated, _ := a.store.updateWebsite(staging.ID, func(s *Website) error {
		s.IsStaging = true
		s.StagingOf = site.Domain
		return nil
	})
	p := a.principal(r)
	a.audit(p.Username, p.Role, "staging.create", d, "from "+site.Domain, clientIP(r))
	writeJSON(w, 201, map[string]any{"ok": true, "staging": updated, "filesCopied": n,
		"message": dbMsg})
}

func wpConfigValue(content, key string) string {
	re := regexp.MustCompile(`define\(\s*['"]` + key + `['"]\s*,\s*['"]([^'"]*)['"]`)
	m := re.FindStringSubmatch(content)
	if len(m) == 2 {
		return m[1]
	}
	return ""
}

func (a *app) cloneWordPressDB(ctx context.Context, prod, staging *Website) string {
	data, err := os.ReadFile(filepath.Join(a.store.docRoot(prod), "wp-config.php"))
	if err != nil {
		return "database not cloned: no wp-config.php on production site."
	}
	srcDB := wpConfigValue(string(data), "DB_NAME")
	if srcDB == "" {
		return "database not cloned: DB_NAME not found in wp-config.php."
	}
	c := a.mysql()
	if ok, note := c.status(ctx); !ok {
		return "database NOT cloned — MySQL unavailable: " + note
	}
	dstDB := srcDB + "_stg"
	if len(dstDB) > 64 {
		dstDB = dstDB[:64]
	}
	if _, err := validateMySQLIdent("database", dstDB); err != nil {
		return "database not cloned: " + err.Error()
	}
	if err := c.execSQL(ctx, sqlCreateDatabase(dstDB)); err != nil {
		return "database clone failed creating " + dstDB + ": " + err.Error()
	}
	// Dump via mariadb-dump/mysqldump piped into mysql client, no shell.
	dumpBin := ""
	for _, cand := range []string{"mariadb-dump", "mysqldump"} {
		if p, err := exec.LookPath(cand); err == nil {
			dumpBin = p
			break
		}
	}
	if dumpBin == "" {
		return "database " + dstDB + " created but dump tool (mariadb-dump) not installed — import manually."
	}
	dumpCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	dump := exec.CommandContext(dumpCtx, dumpBin, "--single-transaction", srcDB)
	var dumpOut bytes.Buffer
	var dumpErr bytes.Buffer
	dump.Stdout = &dumpOut
	dump.Stderr = &dumpErr
	if err := dump.Run(); err != nil {
		return "database dump failed: " + truncStr(dumpErr.String(), 200)
	}
	if _, err := c.run(ctx, "USE "+quoteIdent(dstDB)+";\n"+dumpOut.String()); err != nil {
		return "database import into " + dstDB + " failed: " + err.Error()
	}
	a.recordDatabase(dstDB, staging.Owner)
	// point staging wp-config at cloned DB
	cfgPath := filepath.Join(a.store.docRoot(staging), "wp-config.php")
	if cfg, err := os.ReadFile(cfgPath); err == nil {
		s := strings.Replace(string(cfg), "'"+srcDB+"'", "'"+dstDB+"'", 1)
		s = strings.Replace(s, `"`+srcDB+`"`, `"`+dstDB+`"`, 1)
		os.WriteFile(cfgPath, []byte(s), 0o640)
	}
	return "database cloned " + srcDB + " -> " + dstDB + " and staging wp-config updated."
}

func (a *app) handlePushStaging(w http.ResponseWriter, r *http.Request) {
	staging := a.websiteFor(r, r.PathValue("id"))
	if staging == nil || !staging.IsStaging {
		writeError(w, 404, "staging site not found")
		return
	}
	var body struct {
		Confirm bool `json:"confirm"`
	}
	if !decodeJSON(w, r, &body) || !body.Confirm {
		writeError(w, 400, "confirm:true is required — pushing overwrites production files")
		return
	}
	var prod *Website
	for _, s := range a.store.listWebsites() {
		if s.Domain == staging.StagingOf && a.owns(a.principal(r), s.Owner) {
			prod = s
		}
	}
	if prod == nil {
		writeError(w, 404, "production site not found")
		return
	}
	backupName, _, err := createBackup(a.store.docRoot(prod), a.backupsDir(), prod.Domain)
	if err != nil {
		writeError(w, 500, "backup before push failed, push aborted: "+err.Error())
		return
	}
	// Copy staging files over production, preserving production wp-config.php.
	prodCfg, _ := os.ReadFile(filepath.Join(a.store.docRoot(prod), "wp-config.php"))
	n, err := copyTree(a.store.docRoot(staging), a.store.docRoot(prod))
	if err != nil {
		writeError(w, 500, "push copy failed (backup "+backupName+" kept): "+err.Error())
		return
	}
	if prodCfg != nil {
		os.WriteFile(filepath.Join(a.store.docRoot(prod), "wp-config.php"), prodCfg, 0o640)
	}
	p := a.principal(r)
	a.audit(p.Username, p.Role, "staging.push", prod.Domain, "from "+staging.Domain+" backup "+backupName, clientIP(r))
	a.notify(prod.Owner, "backup", "Staging pushed to "+prod.Domain,
		"Backup taken first: "+backupName)
	writeJSON(w, 200, map[string]any{"ok": true, "filesCopied": n, "backup": backupName,
		"message": "Production files updated from staging. Production wp-config.php preserved; database was not pushed."})
}

// ---------- FTP ----------

var ftpUserRe = regexp.MustCompile(`^[a-z][a-z0-9._-]{1,31}$`)

func hashFTPPPassword(password string) (string, error) {
	hash, _, err := hashMailboxPassword(context.Background(), password)
	if err != nil {
		return "", err
	}
	// strip dovecot scheme prefix for vsftpd crypt format
	if i := strings.Index(hash, "}"); i >= 0 {
		return hash[i+1:], nil
	}
	return hash, nil
}

func (a *app) regenerateFTPConfig() (bool, string) {
	dir := filepath.Join(a.cfg.dataDir, "ftp")
	os.MkdirAll(filepath.Join(dir, "user_config"), 0o750)
	var users strings.Builder
	for _, f := range a.store.snapshot().FTPAccounts {
		if f.Status != "active" {
			continue
		}
		login := f.Username + "@" + f.Domain
		users.WriteString(login + "\n" + f.PasswordHash + "\n")
		home := f.HomeDir
		// resolve absolute local_root
		for _, s := range a.store.listWebsites() {
			if s.Domain == f.Domain {
				if abs, err := safeJoin(a.store.docRoot(s), home); err == nil {
					home = abs
				}
			}
		}
		os.WriteFile(filepath.Join(dir, "user_config", login),
			[]byte("local_root="+home+"\nwrite_enable=YES\n"), 0o640)
	}
	usersPath := filepath.Join(dir, "vsftpd-virtual-users.txt")
	if err := os.WriteFile(usersPath, []byte(users.String()), 0o600); err != nil {
		return false, err.Error()
	}
	if !a.cfg.applyFTP {
		return false, "FTP config generated in data/ftp/ (set PEXORA_APPLY_FTP=1 to apply to vsftpd)"
	}
	if _, err := exec.LookPath("vsftpd"); err != nil {
		return false, "vsftpd not installed — config generated only (install.sh --with-ftp)"
	}
	destDir := a.cfg.ftpDir
	if destDir == "" {
		destDir = "/etc/vsftpd"
	}
	data, _ := os.ReadFile(usersPath)
	if err := os.WriteFile(filepath.Join(destDir, "virtual-users.txt"), data, 0o600); err != nil {
		return false, "could not copy FTP users: " + err.Error()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "systemctl", "reload-or-restart", "vsftpd").CombinedOutput(); err != nil {
		return false, "vsftpd reload failed: " + strings.TrimSpace(string(out))
	}
	return true, "FTP config applied and vsftpd reloaded"
}

func (a *app) handleListFTP(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var out []map[string]any
	for _, f := range a.store.snapshot().FTPAccounts {
		if a.owns(p, f.Owner) {
			out = append(out, map[string]any{"id": f.ID, "owner": f.Owner,
				"username": f.Username, "login": f.Username + "@" + f.Domain,
				"domain": f.Domain, "homeDir": f.HomeDir, "status": f.Status, "createdAt": f.CreatedAt})
		}
	}
	if out == nil {
		out = []map[string]any{}
	}
	_, err := exec.LookPath("vsftpd")
	writeJSON(w, 200, map[string]any{"ok": true, "accounts": out, "vsftpdInstalled": err == nil,
		"applyFTP": a.cfg.applyFTP})
}

func (a *app) handleCreateFTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Domain   string `json:"domain"`
		HomeDir  string `json:"homeDir"`
		Password string `json:"password"`
		Owner    string `json:"owner"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	p := a.principal(r)
	owner, err := a.resolveOwner(p, body.Owner)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if err := a.checkCountLimit(owner, "ftp"); err != nil {
		writeError(w, 403, err.Error())
		return
	}
	body.Username = strings.ToLower(strings.TrimSpace(body.Username))
	if !ftpUserRe.MatchString(body.Username) {
		writeError(w, 400, "FTP username must be lowercase letters/digits/._- starting with a letter")
		return
	}
	domain, err := validateDomain(body.Domain)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	// owner must host the domain (admin exempt via ownsDomain on principal;
	// when admin creates for a user, check that user's sites)
	hosts := p.isAdmin()
	for _, s := range a.store.listWebsites() {
		if s.Domain == domain && s.Owner == owner {
			hosts = true
		}
	}
	if !hosts {
		writeError(w, 403, "you do not host "+domain+" here")
		return
	}
	if body.HomeDir == "" {
		body.HomeDir = "/"
	}
	if strings.Contains(body.HomeDir, "..") || strings.ContainsAny(body.HomeDir, "\n\r") {
		writeError(w, 400, "invalid home directory")
		return
	}
	pw := body.Password
	generated := false
	if pw == "" {
		pw, _ = generatePassword()
		generated = true
	}
	hash, err := hashFTPPPassword(pw)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	for _, f := range a.store.snapshot().FTPAccounts {
		if f.Username == body.Username && f.Domain == domain {
			writeError(w, 409, "FTP account already exists")
			return
		}
	}
	id, _ := randomToken(8)
	acc := &FTPAccount{ID: id, Owner: owner, Username: body.Username, Domain: domain,
		HomeDir: body.HomeDir, PasswordHash: hash, Status: "active", CreatedAt: nowUTC()}
	_ = a.store.mutate(func(d *storeData) error {
		d.FTPAccounts = append(d.FTPAccounts, acc)
		return nil
	})
	applied, msg := a.regenerateFTPConfig()
	a.audit(p.Username, p.Role, "ftp.create", body.Username+"@"+domain, "", clientIP(r))
	resp := map[string]any{"ok": true, "login": body.Username + "@" + domain,
		"applied": applied, "message": msg}
	if generated {
		resp["password"] = pw
		resp["passwordNote"] = "generated — save it now, it will not be shown again"
	}
	writeJSON(w, 201, resp)
}

func (a *app) handleDeleteFTP(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	id := r.PathValue("id")
	found := false
	_ = a.store.mutate(func(d *storeData) error {
		kept := d.FTPAccounts[:0]
		for _, f := range d.FTPAccounts {
			if f.ID == id && a.owns(p, f.Owner) {
				found = true
				continue
			}
			kept = append(kept, f)
		}
		d.FTPAccounts = kept
		return nil
	})
	if !found {
		writeError(w, 404, "FTP account not found")
		return
	}
	_, msg := a.regenerateFTPConfig()
	writeJSON(w, 200, map[string]any{"ok": true, "message": msg})
}

// ---------- TOTP 2FA ----------

func totpCode(secret []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, secret)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset])&0x7f)<<24 | uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 | uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1000000)
}

func verifyTOTP(secretB32, code string, at time.Time) bool {
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).
		DecodeString(strings.ToUpper(strings.ReplaceAll(secretB32, " ", "")))
	if err != nil {
		return false
	}
	code = strings.TrimSpace(code)
	counter := uint64(at.Unix() / 30)
	for _, c := range []uint64{counter - 1, counter, counter + 1} {
		if subtle.ConstantTimeCompare([]byte(totpCode(secret, c)), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

type totpState struct {
	Secret, Pending string
	Enabled         bool
	Recovery        []string
}

func (a *app) getTOTP(username string) totpState {
	if username == a.admin.Username {
		return totpState{a.admin.TOTPSecret, a.admin.TOTPPending, a.admin.TOTPEnabled, a.admin.RecoveryHashes}
	}
	if u := a.store.getUser(username); u != nil {
		return totpState{u.TOTPSecret, u.TOTPPending, u.TOTPEnabled, u.RecoveryHashes}
	}
	return totpState{}
}

func (a *app) setTOTP(username string, st totpState) error {
	if username == a.admin.Username {
		a.admin.TOTPSecret, a.admin.TOTPPending = st.Secret, st.Pending
		a.admin.TOTPEnabled, a.admin.RecoveryHashes = st.Enabled, st.Recovery
		return saveAdmin(a.cfg.dataDir, a.admin)
	}
	return a.store.mutate(func(d *storeData) error {
		for _, u := range d.Users {
			if u.Username == username {
				u.TOTPSecret, u.TOTPPending = st.Secret, st.Pending
				u.TOTPEnabled, u.RecoveryHashes = st.Enabled, st.Recovery
				return nil
			}
		}
		return fmt.Errorf("user not found")
	})
}

func hashRecoveryCode(code string) string {
	salt, hash, _ := hashPassword(strings.ToUpper(strings.ReplaceAll(code, "-", "")))
	return salt + ":" + hash
}

func verifyRecoveryCode(stored, code string) bool {
	parts := strings.SplitN(stored, ":", 2)
	if len(parts) != 2 {
		return false
	}
	rec := &adminRecord{Salt: parts[0], Hash: parts[1], Iterations: pbkdf2Iterations}
	return verifyPassword(rec, strings.ToUpper(strings.ReplaceAll(code, "-", "")))
}

// checkSecondFactor returns true if login may proceed. Consumes recovery codes.
func (a *app) checkSecondFactor(username, code string) (ok bool, required bool) {
	st := a.getTOTP(username)
	if !st.Enabled {
		return true, false
	}
	if code == "" {
		return false, true
	}
	if verifyTOTP(st.Secret, code, time.Now()) {
		return true, true
	}
	for i, h := range st.Recovery {
		if verifyRecoveryCode(h, code) {
			st.Recovery = append(st.Recovery[:i], st.Recovery[i+1:]...)
			a.setTOTP(username, st)
			a.notify(username, "system", "Recovery code used",
				"A 2FA recovery code was used to sign in. Remaining: "+strconv.Itoa(len(st.Recovery)))
			return true, true
		}
	}
	return false, true
}

func (a *app) verifyOwnPassword(p principal, password string) bool {
	if p.isAdmin() {
		return verifyPassword(a.admin, password)
	}
	u := a.store.getUser(p.Username)
	return u != nil && verifyPanelPassword(u, password)
}

func (a *app) handle2FAEnroll(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var body struct {
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if !a.verifyOwnPassword(p, body.Password) {
		writeError(w, 403, "current password is wrong")
		return
	}
	raw := make([]byte, 20)
	rand.Read(raw)
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	st := a.getTOTP(p.Username)
	st.Pending = secret
	if err := a.setTOTP(p.Username, st); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	uri := fmt.Sprintf("otpauth://totp/PexoraPanel:%s?secret=%s&issuer=PexoraPanel&digits=6&period=30",
		p.Username, secret)
	writeJSON(w, 200, map[string]any{"ok": true, "secret": secret, "otpauthUri": uri,
		"message": "Add this secret to your authenticator app, then verify a code to enable 2FA. The secret is shown once."})
}

func (a *app) handle2FAVerify(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var body struct {
		Code string `json:"code"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	st := a.getTOTP(p.Username)
	if st.Pending == "" {
		writeError(w, 400, "no pending 2FA enrollment — start enrollment first")
		return
	}
	if !verifyTOTP(st.Pending, body.Code, time.Now()) {
		writeError(w, 400, "code does not match — check your authenticator app time")
		return
	}
	codes := []string{}
	hashes := []string{}
	for i := 0; i < 8; i++ {
		b := make([]byte, 5)
		rand.Read(b)
		code := strings.ToUpper(fmt.Sprintf("%x-%x", b[:3], b[3:]))
		codes = append(codes, code)
		hashes = append(hashes, hashRecoveryCode(code))
	}
	st.Secret, st.Pending, st.Enabled, st.Recovery = st.Pending, "", true, hashes
	if err := a.setTOTP(p.Username, st); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	a.audit(p.Username, p.Role, "2fa.enable", p.Username, "", clientIP(r))
	writeJSON(w, 200, map[string]any{"ok": true, "recoveryCodes": codes,
		"message": "2FA enabled. Save these recovery codes now — each works once and they will not be shown again."})
}

func (a *app) handle2FADisable(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var body struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if !a.verifyOwnPassword(p, body.Password) {
		writeError(w, 403, "current password is wrong")
		return
	}
	st := a.getTOTP(p.Username)
	if st.Enabled && !verifyTOTP(st.Secret, body.Code, time.Now()) {
		writeError(w, 403, "a valid 2FA code is required to disable 2FA")
		return
	}
	a.setTOTP(p.Username, totpState{})
	a.audit(p.Username, p.Role, "2fa.disable", p.Username, "", clientIP(r))
	writeJSON(w, 200, map[string]any{"ok": true, "message": "2FA disabled"})
}

// ---------- Bandwidth accounting ----------

var nginxLogRe = regexp.MustCompile(`\[(\d{2})/(\w{3})/(\d{4})[^\]]*\]\s+"[^"]*"\s+\d{3}\s+(\d+)`)

var monthNum = map[string]int{"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
	"Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}

// parseNginxLog sums bytes_sent for the given year-month from combined logs.
func parseNginxLog(r io.Reader, year int, month time.Month) int64 {
	var total int64
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		m := nginxLogRe.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		y, _ := strconv.Atoi(m[3])
		if y == year && monthNum[m[2]] == int(month) {
			n, _ := strconv.ParseInt(m[4], 10, 64)
			total += n
		}
	}
	return total
}

func (a *app) bandwidthForDomain(domain string, year int, month time.Month) (int64, bool) {
	dir := a.cfg.nginxLogDir
	if dir == "" {
		dir = "/var/log/nginx"
	}
	var total int64
	found := false
	for _, suffix := range []string{".access.log", ".access.log.1"} {
		f, err := os.Open(filepath.Join(dir, domain+suffix))
		if err != nil {
			continue
		}
		found = true
		total += parseNginxLog(f, year, month)
		f.Close()
	}
	return total, found
}

func (a *app) handleBandwidth(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	type row struct {
		Domain string `json:"domain"`
		Owner  string `json:"owner"`
		Bytes  int64  `json:"bytes"`
		Log    bool   `json:"logFound"`
	}
	var rows []row
	var total int64
	anyLog := false
	for _, s := range a.visibleWebsites(r) {
		b, found := a.bandwidthForDomain(s.Domain, now.Year(), now.Month())
		rows = append(rows, row{s.Domain, s.Owner, b, found})
		total += b
		anyLog = anyLog || found
	}
	if rows == nil {
		rows = []row{}
	}
	note := "Bytes served this month from nginx access logs."
	if !anyLog {
		note = "No nginx access logs found for your sites yet (looked in " +
			emptyOr(a.cfg.nginxLogDir, "/var/log/nginx") + ") — bandwidth shows 0 until logs exist on the server."
	}
	writeJSON(w, 200, map[string]any{"ok": true, "month": now.Format("2006-01"),
		"totalBytes": total, "sites": rows, "note": note})
}

// ---------- Audit + notifications ----------

func (a *app) handleAuditLog(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var out []*AuditEntry
	for _, e := range a.store.snapshot().AuditLog {
		if p.isAdmin() || e.Actor == p.Username {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At > out[j].At })
	if len(out) > 300 {
		out = out[:300]
	}
	if out == nil {
		out = []*AuditEntry{}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "entries": out})
}

func (a *app) generateSystemNotifications() {
	// SSL expiring within 14 days, disk near limit — deduped by title/day.
	day := time.Now().UTC().Format("2006-01-02")
	existing := map[string]bool{}
	for _, n := range a.store.snapshot().Notifications {
		if strings.HasPrefix(n.CreatedAt, day) {
			existing[n.Owner+"|"+n.Title] = true
		}
	}
	for _, s := range a.store.listWebsites() {
		if s.SSLExpiresAt != "" {
			if exp, err := time.Parse(time.RFC3339, s.SSLExpiresAt); err == nil {
				days := int(time.Until(exp).Hours() / 24)
				if days <= 14 {
					title := "SSL expiring soon: " + s.Domain
					if !existing[s.Owner+"|"+title] {
						a.notify(s.Owner, "ssl", title,
							fmt.Sprintf("Certificate expires in %d days (%s). Renew from SSL / Security.", days, s.SSLExpiresAt))
					}
				}
			}
		}
	}
	for _, u := range a.store.snapshot().Users {
		if u.DiskLimitMB > 0 {
			used := a.usageFor(u.Username).DiskUsedBytes
			if used > u.DiskLimitMB*1024*1024*9/10 {
				title := "Disk almost full"
				if !existing[u.Username+"|"+title] {
					a.notify(u.Username, "disk", title,
						fmt.Sprintf("Using %d MB of %d MB. Delete old backups/files or ask admin to raise the limit.",
							used/(1024*1024), u.DiskLimitMB))
				}
			}
		}
	}
}

func (a *app) handleNotifications(w http.ResponseWriter, r *http.Request) {
	a.generateSystemNotifications()
	p := a.principal(r)
	var out []*Notification
	unread := 0
	for _, n := range a.store.snapshot().Notifications {
		if n.Owner == p.Username || (p.isAdmin() && n.Owner == a.admin.Username) {
			out = append(out, n)
			if !n.Read {
				unread++
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	if out == nil {
		out = []*Notification{}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "notifications": out, "unread": unread})
}

func (a *app) handleMarkNotificationsRead(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	_ = a.store.mutate(func(d *storeData) error {
		for _, n := range d.Notifications {
			if n.Owner == p.Username {
				n.Read = true
			}
		}
		return nil
	})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---------- Update check ----------

func (a *app) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	url := a.cfg.updateManifestURL
	if url == "" {
		url = "https://raw.githubusercontent.com/sovrabroy/pexorapanel/main/version.json"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": true, "currentVersion": version,
			"updateAvailable": false, "reachable": false,
			"message": "Update server unreachable (" + err.Error() + "). Check the GitHub releases page and update manually from a release bundle."})
		return
	}
	defer resp.Body.Close()
	var manifest struct {
		Version   string `json:"version"`
		Changelog string `json:"changelog"`
		URL       string `json:"url"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&manifest); err != nil || manifest.Version == "" {
		writeJSON(w, 200, map[string]any{"ok": true, "currentVersion": version,
			"updateAvailable": false, "reachable": false,
			"message": "Update manifest at " + url + " is not valid JSON."})
		return
	}
	available := manifest.Version != version
	msg := "You are on the latest version."
	if available {
		msg = "Version " + manifest.Version + " is available. PexoraPanel never auto-replaces its binary — download the bundle, back up the old binary, then install."
	}
	writeJSON(w, 200, map[string]any{"ok": true, "currentVersion": version,
		"latestVersion": manifest.Version, "updateAvailable": available,
		"changelog": manifest.Changelog, "url": manifest.URL, "reachable": true, "message": msg})
}

// ---------- Scheduled backups ----------

func (a *app) handleBackupSchedule(w http.ResponseWriter, r *http.Request) {
	site := a.websiteFor(r, r.PathValue("id"))
	if site == nil {
		writeError(w, 404, "website not found")
		return
	}
	var body struct {
		Schedule string `json:"schedule"` // "" | daily | weekly
		Keep     int    `json:"keep"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Schedule != "" && body.Schedule != "daily" && body.Schedule != "weekly" {
		writeError(w, 400, "schedule must be daily, weekly or empty (off)")
		return
	}
	if body.Keep <= 0 {
		body.Keep = 7
	}
	if body.Keep > 60 {
		writeError(w, 400, "keep must be 1-60")
		return
	}
	updated, err := a.store.updateWebsite(site.ID, func(s *Website) error {
		s.BackupSchedule = body.Schedule
		s.BackupKeep = body.Keep
		return nil
	})
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	// Sync a cron job that calls the panel's own backup via a marker command.
	label := "PexoraPanel scheduled backup: " + site.Domain
	_ = a.store.mutate(func(d *storeData) error {
		kept := d.CronJobs[:0]
		for _, j := range d.CronJobs {
			if j.Label == label && j.Owner == site.Owner {
				continue
			}
			kept = append(kept, j)
		}
		d.CronJobs = kept
		if body.Schedule != "" {
			sched := "30 2 * * *"
			if body.Schedule == "weekly" {
				sched = "30 2 * * 0"
			}
			id, _ := randomToken(8)
			d.CronJobs = append(d.CronJobs, &CronJob{ID: id, Owner: site.Owner,
				Label: label, Schedule: sched,
				Command: "pexorapanel-backup " + site.Domain + " # handled by panel scheduler",
				Enabled: true, CreatedAt: nowUTC()})
		}
		return nil
	})
	a.regenerateCrontab(site.Owner)
	msg := "scheduled backups off"
	if body.Schedule != "" {
		msg = body.Schedule + " backups scheduled (keep last " + strconv.Itoa(body.Keep) +
			"). The panel scheduler runs them while the panel is up; a cron entry is also recorded."
	}
	writeJSON(w, 200, map[string]any{"ok": true, "website": updated, "message": msg})
}

// runScheduledBackups is called by the panel scheduler goroutine and by
// tests directly. Prunes to BackupKeep per site.
func (a *app) runScheduledBackups(force bool) []string {
	var done []string
	now := time.Now().UTC()
	for _, s := range a.store.listWebsites() {
		if s.BackupSchedule == "" {
			continue
		}
		if !force {
			// daily at 02:30 UTC, weekly Sunday 02:30 UTC (checked hourly)
			if now.Hour() != 2 {
				continue
			}
			if s.BackupSchedule == "weekly" && now.Weekday() != time.Sunday {
				continue
			}
			// skip if a backup already exists today
			today := s.Domain + "-" + now.Format("20060102")
			exists := false
			if list, err := listBackups(a.backupsDir()); err == nil {
				for _, b := range list {
					if strings.HasPrefix(b.Name, today) {
						exists = true
					}
				}
			}
			if exists {
				continue
			}
		}
		name, _, err := createBackup(a.store.docRoot(s), a.backupsDir(), s.Domain)
		if err != nil {
			a.notify(s.Owner, "backup", "Scheduled backup failed: "+s.Domain, err.Error())
			continue
		}
		// retention pruning
		keep := s.BackupKeep
		if keep <= 0 {
			keep = 7
		}
		if list, err := listBackups(a.backupsDir()); err == nil {
			var mine []backupEntry
			for _, b := range list {
				if strings.HasPrefix(b.Name, s.Domain+"-") {
					mine = append(mine, b)
				}
			}
			sort.Slice(mine, func(i, j int) bool { return mine[i].ModTime > mine[j].ModTime })
			for i, b := range mine {
				if i >= keep {
					os.Remove(filepath.Join(a.backupsDir(), b.Name))
				}
			}
		}
		a.notify(s.Owner, "backup", "Scheduled backup done: "+s.Domain, name)
		done = append(done, name)
	}
	return done
}

var _ = sha512.Size
