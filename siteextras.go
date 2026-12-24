package main

import (
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func renderSiteExtras(w *Website, docRoot string) string {
	var b strings.Builder
	for _, r := range w.Redirects {
		fmt.Fprintf(&b, "    location = %s { return %d %s; }\n", r.Source, r.Code, r.Target)
	}
	for _, rule := range w.IPRules {
		fmt.Fprintf(&b, "    %s %s;\n", rule.Action, rule.IP)
	}
	if w.DirPrivacy != nil && w.DirPrivacy.Enabled {
		fmt.Fprintf(&b, "    location %s { auth_basic \"Restricted\"; auth_basic_user_file %s/.htpasswd-pexora; try_files $uri $uri/ /index.php?$args; }\n",
			w.DirPrivacy.Path, docRoot)
	}
	for code := range w.ErrorPages {
		fmt.Fprintf(&b, "    error_page %s /%s.html;\n", code, code)
	}
	return b.String()
}

func (a *app) handleSiteExtras(w http.ResponseWriter, r *http.Request) {
	site := a.websiteFor(r, r.PathValue("id"))
	if site == nil {
		writeError(w, http.StatusNotFound, "website not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "website": site,
		"redirects": site.Redirects, "ipRules": site.IPRules,
		"dirPrivacy": site.DirPrivacy, "errorPages": site.ErrorPages,
		"backupSchedule": site.BackupSchedule, "backupKeep": site.BackupKeep})
}

func (a *app) mutateSite(w http.ResponseWriter, r *http.Request, fn func(*Website) error) bool {
	site := a.websiteFor(r, r.PathValue("id"))
	if site == nil {
		writeError(w, http.StatusNotFound, "website not found")
		return false
	}
	updated, err := a.store.updateWebsite(site.ID, fn)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return false
	}
	a.regenerateVhost(updated)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "website": updated,
		"message": "Saved and vhost regenerated."})
	return true
}

func (a *app) handleAddRedirect(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Source string `json:"source"`
		Target string `json:"target"`
		Code   int    `json:"code"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if !strings.HasPrefix(body.Source, "/") || body.Target == "" {
		writeError(w, http.StatusBadRequest, "source must start with / and target required")
		return
	}
	if body.Code != 302 {
		body.Code = 301
	}
	id, _ := randomToken(6)
	a.mutateSite(w, r, func(s *Website) error {
		s.Redirects = append(s.Redirects, RedirectRule{ID: id, Source: body.Source,
			Target: body.Target, Code: body.Code, CreatedAt: time.Now().UTC().Format(time.RFC3339)})
		return nil
	})
}

func (a *app) handleDeleteRedirect(w http.ResponseWriter, r *http.Request) {
	rid := r.PathValue("rid")
	a.mutateSite(w, r, func(s *Website) error {
		kept := s.Redirects[:0]
		for _, x := range s.Redirects {
			if x.ID != rid {
				kept = append(kept, x)
			}
		}
		s.Redirects = kept
		return nil
	})
}

func (a *app) handleErrorPage(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code string `json:"code"`
		HTML string `json:"html"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Code != "404" && body.Code != "500" {
		writeError(w, http.StatusBadRequest, "code must be 404 or 500")
		return
	}
	site := a.websiteFor(r, r.PathValue("id"))
	if site == nil {
		writeError(w, http.StatusNotFound, "website not found")
		return
	}
	os.WriteFile(filepath.Join(a.store.docRoot(site), body.Code+".html"), []byte(body.HTML), 0o644)
	a.mutateSite(w, r, func(s *Website) error {
		if s.ErrorPages == nil {
			s.ErrorPages = map[string]string{}
		}
		s.ErrorPages[body.Code] = body.HTML
		return nil
	})
}

func (a *app) handleDirPrivacy(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path     string `json:"path"`
		Username string `json:"username"`
		Password string `json:"password"`
		Enabled  bool   `json:"enabled"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	site := a.websiteFor(r, r.PathValue("id"))
	if site == nil {
		writeError(w, http.StatusNotFound, "website not found")
		return
	}
	if body.Enabled {
		h := sha1.Sum([]byte(body.Password))
		line := body.Username + ":{SHA}" + base64.StdEncoding.EncodeToString(h[:]) + "\n"
		os.WriteFile(filepath.Join(a.store.docRoot(site), ".htpasswd-pexora"), []byte(line), 0o640)
	}
	a.mutateSite(w, r, func(s *Website) error {
		s.DirPrivacy = &DirPrivacy{Path: body.Path, Username: body.Username, Enabled: body.Enabled}
		return nil
	})
}

func (a *app) handleIPRules(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		rid := r.PathValue("rid")
		a.mutateSite(w, r, func(s *Website) error {
			kept := s.IPRules[:0]
			for _, x := range s.IPRules {
				if x.ID != rid {
					kept = append(kept, x)
				}
			}
			s.IPRules = kept
			return nil
		})
		return
	}
	var body struct {
		IP     string `json:"ip"`
		Action string `json:"action"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Action != "allow" {
		body.Action = "deny"
	}
	id, _ := randomToken(6)
	a.mutateSite(w, r, func(s *Website) error {
		s.IPRules = append(s.IPRules, IPRule{ID: id, IP: body.IP, Action: body.Action})
		return nil
	})
}

func (a *app) handleBackupSchedule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Schedule string `json:"schedule"`
		Keep     int    `json:"keep"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	a.mutateSite(w, r, func(s *Website) error {
		s.BackupSchedule, s.BackupKeep = body.Schedule, body.Keep
		return nil
	})
}
