package main

// Malware scanner (v1.0): heuristic + signature scan of a website
// docroot, optional ClamAV, quarantine/restore. Never auto-deletes.

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type scanRule struct {
	sev    string
	name   string
	re     *regexp.Regexp
	advice string
}

var scanRules = []scanRule{
	{"critical", "eval of decoded payload", regexp.MustCompile(`(?i)eval\s*\(\s*(base64_decode|gzinflate|str_rot13|gzuncompress)\s*\(`),
		"Classic webshell pattern. Quarantine and inspect; restore site from a clean backup."},
	{"critical", "assert/request code execution", regexp.MustCompile(`(?i)(assert|preg_replace\s*\(\s*['"][^'"]*/e)\s*\(.*\$_(GET|POST|REQUEST|COOKIE)`),
		"Remote code execution from request data. Quarantine immediately."},
	{"critical", "shell command from request", regexp.MustCompile(`(?i)(shell_exec|passthru|system|exec|popen|proc_open)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)`),
		"Command execution controlled by visitor input. Quarantine immediately."},
	{"high", "known webshell markers", regexp.MustCompile(`(?i)(c99shell|r57shell|wso\s*shell|b374k|FilesMan|mini\s*shell|shellbot|phpshell)`),
		"File mentions a known webshell family. Quarantine and check access logs."},
	{"high", "base64_decode + create_function", regexp.MustCompile(`(?i)create_function\s*\([^)]*base64_decode`),
		"Obfuscated code execution. Review or quarantine."},
	{"medium", "long base64 blob", regexp.MustCompile(`[A-Za-z0-9+/]{400,}={0,2}`),
		"Very long encoded string — can be legit (fonts/images) or a hidden payload. Review."},
	{"medium", "eval usage", regexp.MustCompile(`(?i)\beval\s*\(`),
		"eval() is risky; legit plugins rarely need it. Review the file."},
	{"medium", "file upload handler", regexp.MustCompile(`(?i)move_uploaded_file\s*\(`),
		"Upload handlers in unexpected places are a common backdoor. Verify it belongs to your app."},
	{"low", "base64_decode usage", regexp.MustCompile(`(?i)base64_decode\s*\(`),
		"Common in legit code; flagged for awareness only."},
}

var shellFileNames = map[string]bool{
	"c99.php": true, "r57.php": true, "shell.php": true, "wso.php": true,
	"b374k.php": true, "cmd.php": true, "backdoor.php": true, "mini.php": true,
}

func scanDocRoot(docRoot string) (findings []*ScanFinding, filesSeen int) {
	now := time.Now()
	filepath.Walk(docRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		rel, _ := filepath.Rel(docRoot, path)
		rel = filepath.ToSlash(rel)
		filesSeen++
		lower := strings.ToLower(info.Name())
		ext := strings.ToLower(filepath.Ext(lower))
		inUploads := strings.Contains("/"+rel, "/wp-content/uploads/") || strings.Contains("/"+rel, "/uploads/")
		if shellFileNames[lower] {
			findings = append(findings, &ScanFinding{Severity: "critical", File: rel,
				Rule: "known webshell filename", Advice: "Quarantine and investigate how it got there."})
		}
		if inUploads && (ext == ".php" || ext == ".phtml" || ext == ".php5" || ext == ".phar") {
			findings = append(findings, &ScanFinding{Severity: "high", File: rel,
				Rule:   "PHP file inside uploads directory",
				Advice: "Uploads should hold media only. Quarantine unless you placed it there."})
		}
		if (ext == ".jpg" || ext == ".png" || ext == ".gif") && info.Size() > 0 {
			head := make([]byte, 512)
			if f, err := os.Open(path); err == nil {
				n, _ := f.Read(head)
				f.Close()
				if strings.Contains(string(head[:n]), "<?php") {
					findings = append(findings, &ScanFinding{Severity: "critical", File: rel,
						Rule: "PHP code hidden in image file", Advice: "Quarantine immediately."})
				}
			}
		}
		// Recently modified PHP (last 48h) outside wp-admin/wp-includes core updates is worth a look.
		if ext == ".php" && now.Sub(info.ModTime()) < 48*time.Hour && info.Size() < 200*1024 {
			// only note it if another rule also hits (below) — avoid noise
		}
		if info.Size() > 2*1024*1024 {
			return nil // skip huge files for content scan
		}
		if ext != ".php" && ext != ".phtml" && ext != ".php5" && ext != ".js" && ext != ".html" && ext != ".htm" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		content := string(data)
		lines := strings.Split(content, "\n")
		for _, rule := range scanRules {
			loc := rule.re.FindStringIndex(content)
			if loc == nil {
				continue
			}
			lineNo := strings.Count(content[:loc[0]], "\n") + 1
			snippet := ""
			if lineNo-1 < len(lines) {
				snippet = truncStr(strings.TrimSpace(lines[lineNo-1]), 160)
			}
			findings = append(findings, &ScanFinding{Severity: rule.sev, File: rel,
				Line: lineNo, Rule: rule.name, Snippet: snippet, Advice: rule.advice})
		}
		return nil
	})
	if findings == nil {
		findings = []*ScanFinding{}
	}
	return findings, filesSeen
}

func clamAVScan(docRoot string) string {
	bin, err := exec.LookPath("clamscan")
	if err != nil {
		return "not installed"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "--no-summary", "-r", "-i", docRoot).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "FOUND") {
			return "infected: " + truncStr(strings.TrimSpace(string(out)), 400)
		}
		return "error: " + truncStr(strings.TrimSpace(string(out)), 200)
	}
	return "clean"
}

func (a *app) handleScan(w http.ResponseWriter, r *http.Request) {
	var body struct {
		WebsiteID string `json:"websiteId"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	site := a.websiteFor(r, body.WebsiteID)
	if site == nil {
		writeError(w, 404, "website not found")
		return
	}
	started := nowUTC()
	findings, seen := scanDocRoot(a.store.docRoot(site))
	clam := clamAVScan(a.store.docRoot(site))
	crit, high := 0, 0
	for _, f := range findings {
		if f.Severity == "critical" {
			crit++
		}
		if f.Severity == "high" {
			high++
		}
	}
	id, _ := randomToken(8)
	summary := fmt.Sprintf("%d files scanned, %d findings (%d critical, %d high). ClamAV: %s",
		seen, len(findings), crit, high, clam)
	rep := &ScanReport{ID: id, Owner: site.Owner, Domain: site.Domain,
		StartedAt: started, FinishedAt: nowUTC(), FilesSeen: seen,
		ClamAV: clam, Findings: findings, Summary: summary}
	_ = a.store.mutate(func(d *storeData) error {
		d.Scans = append(d.Scans, rep)
		if len(d.Scans) > 100 {
			d.Scans = d.Scans[len(d.Scans)-100:]
		}
		return nil
	})
	p := a.principal(r)
	a.audit(p.Username, p.Role, "scan.run", site.Domain, summary, clientIP(r))
	if crit+high > 0 {
		a.notify(site.Owner, "scan", "Malware scan findings on "+site.Domain, summary)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "scan": rep,
		"warning": "Heuristic scan — false positives happen. Nothing was deleted; quarantine files you do not recognise and restore from a clean backup if critical findings are real."})
}

func (a *app) handleListScans(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var out []*ScanReport
	for _, s := range a.store.snapshot().Scans {
		if a.owns(p, s.Owner) {
			out = append(out, s)
		}
	}
	if out == nil {
		out = []*ScanReport{}
	}
	_, clamErr := exec.LookPath("clamscan")
	writeJSON(w, 200, map[string]any{"ok": true, "scans": out, "clamAvInstalled": clamErr == nil})
}

func (a *app) quarantineDir() string { return filepath.Join(a.cfg.dataDir, "quarantine") }

func (a *app) handleQuarantine(w http.ResponseWriter, r *http.Request) {
	var body struct {
		WebsiteID string `json:"websiteId"`
		File      string `json:"file"`
		Reason    string `json:"reason"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	site := a.websiteFor(r, body.WebsiteID)
	if site == nil {
		writeError(w, 404, "website not found")
		return
	}
	src, err := safeJoin(a.store.docRoot(site), body.File)
	if err != nil {
		writeError(w, 400, "invalid file path")
		return
	}
	info, err := os.Stat(src)
	if err != nil || info.IsDir() {
		writeError(w, 404, "file not found")
		return
	}
	os.MkdirAll(a.quarantineDir(), 0o750)
	id, _ := randomToken(8)
	stored := id + "-" + filepath.Base(src) + ".quarantined"
	dest := filepath.Join(a.quarantineDir(), stored)
	if err := os.Rename(src, dest); err != nil {
		// cross-device fallback: copy + remove
		data, rerr := os.ReadFile(src)
		if rerr != nil {
			writeError(w, 500, "could not quarantine file")
			return
		}
		if werr := os.WriteFile(dest, data, 0o600); werr != nil {
			writeError(w, 500, "could not quarantine file")
			return
		}
		os.Remove(src)
	}
	os.Chmod(dest, 0o600)
	item := &QuarantineItem{ID: id, Owner: site.Owner, Domain: site.Domain,
		OrigRel: filepath.ToSlash(body.File), StoredName: stored,
		Reason: truncStr(body.Reason, 200), Quarantined: nowUTC()}
	_ = a.store.mutate(func(d *storeData) error {
		d.Quarantine = append(d.Quarantine, item)
		return nil
	})
	p := a.principal(r)
	a.audit(p.Username, p.Role, "scan.quarantine", site.Domain, body.File, clientIP(r))
	writeJSON(w, 200, map[string]any{"ok": true, "item": item})
}

func (a *app) handleListQuarantine(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var out []*QuarantineItem
	for _, q := range a.store.snapshot().Quarantine {
		if a.owns(p, q.Owner) {
			out = append(out, q)
		}
	}
	if out == nil {
		out = []*QuarantineItem{}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "items": out})
}

func (a *app) quarantineFor(r *http.Request, id string) *QuarantineItem {
	p := a.principal(r)
	for _, q := range a.store.snapshot().Quarantine {
		if q.ID == id && a.owns(p, q.Owner) {
			return q
		}
	}
	return nil
}

func (a *app) handleRestoreQuarantine(w http.ResponseWriter, r *http.Request) {
	q := a.quarantineFor(r, r.PathValue("id"))
	if q == nil {
		writeError(w, 404, "quarantine item not found")
		return
	}
	// find site by domain owned by q.Owner
	var site *Website
	for _, s := range a.store.snapshot().Websites {
		if s.Domain == q.Domain {
			site = s
		}
	}
	if site == nil {
		writeError(w, 404, "website no longer exists")
		return
	}
	dest, err := safeJoin(a.store.docRoot(site), q.OrigRel)
	if err != nil {
		writeError(w, 400, "invalid restore path")
		return
	}
	if _, err := os.Stat(dest); err == nil {
		writeError(w, 409, "a file already exists at the original path — rename or remove it first")
		return
	}
	os.MkdirAll(filepath.Dir(dest), 0o755)
	src := filepath.Join(a.quarantineDir(), q.StoredName)
	if err := os.Rename(src, dest); err != nil {
		data, rerr := os.ReadFile(src)
		if rerr != nil {
			writeError(w, 500, "quarantined file missing on disk")
			return
		}
		if werr := os.WriteFile(dest, data, 0o644); werr != nil {
			writeError(w, 500, "could not restore file")
			return
		}
		os.Remove(src)
	}
	_ = a.store.mutate(func(d *storeData) error {
		kept := d.Quarantine[:0]
		for _, e := range d.Quarantine {
			if e.ID != q.ID {
				kept = append(kept, e)
			}
		}
		d.Quarantine = kept
		return nil
	})
	p := a.principal(r)
	a.audit(p.Username, p.Role, "scan.quarantine.restore", q.Domain, q.OrigRel, clientIP(r))
	writeJSON(w, 200, map[string]any{"ok": true, "message": "restored to " + q.OrigRel})
}

func (a *app) handleDeleteQuarantine(w http.ResponseWriter, r *http.Request) {
	q := a.quarantineFor(r, r.PathValue("id"))
	if q == nil {
		writeError(w, 404, "quarantine item not found")
		return
	}
	os.Remove(filepath.Join(a.quarantineDir(), q.StoredName))
	_ = a.store.mutate(func(d *storeData) error {
		kept := d.Quarantine[:0]
		for _, e := range d.Quarantine {
			if e.ID != q.ID {
				kept = append(kept, e)
			}
		}
		d.Quarantine = kept
		return nil
	})
	p := a.principal(r)
	a.audit(p.Username, p.Role, "scan.quarantine.delete", q.Domain, q.OrigRel, clientIP(r))
	writeJSON(w, 200, map[string]any{"ok": true})
}
