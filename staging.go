package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func copyTreeCount(src, dst string) (int, error) {
	count := 0
	err := filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(src, path)
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		in, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer in.Close()
		os.MkdirAll(filepath.Dir(target), 0o755)
		out, err := os.Create(target)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, in)
		out.Close()
		count++
		return err
	})
	return count, err
}

func (a *app) handleCreateStaging(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	src := a.websiteFor(r, r.PathValue("id"))
	if src == nil {
		writeError(w, http.StatusNotFound, "website not found")
		return
	}
	var body struct {
		Domain string `json:"domain"`
	}
	decodeJSON(w, r, &body)
	domain := strings.TrimSpace(body.Domain)
	if domain == "" {
		domain = "staging." + src.Domain
	}
	domain, err := validateDomain(domain)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	site, err := newWebsite(domain, src.PHPVersion)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	site.Owner, site.IsStaging, site.StagingOf = src.Owner, true, src.Domain
	docRoot := a.store.docRoot(site)
	os.MkdirAll(docRoot, 0o755)
	if err := a.store.addWebsite(site); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	n, _ := copyTreeCount(a.store.docRoot(src), docRoot)
	a.writePoolConfig(site)
	a.regenerateVhost(site)
	a.ensureZone(site)
	a.audit(p.Username, p.Role, "website.staging", domain, "of "+src.Domain, clientIP(r))
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "staging": site,
		"filesCopied": n, "message": "Staging site created."})
}

func (a *app) handlePushStaging(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	stg := a.websiteFor(r, r.PathValue("id"))
	if stg == nil || !stg.IsStaging {
		writeError(w, http.StatusNotFound, "staging site not found")
		return
	}
	var prod *Website
	for _, s := range a.store.snapshot().Websites {
		if s.Domain == stg.StagingOf {
			prod = s
		}
	}
	if prod == nil {
		writeError(w, http.StatusNotFound, "production site not found")
		return
	}
	prodRoot, stgRoot := a.store.docRoot(prod), a.store.docRoot(stg)
	wpConfig, _ := os.ReadFile(filepath.Join(prodRoot, "wp-config.php"))
	n, err := copyTreeCount(stgRoot, prodRoot)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(wpConfig) > 0 {
		os.WriteFile(filepath.Join(prodRoot, "wp-config.php"), wpConfig, 0o644)
	}
	a.audit(p.Username, p.Role, "website.staging.push", prod.Domain, "from "+stg.Domain, clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "filesCopied": n,
		"message": "Staging pushed to live."})
}
