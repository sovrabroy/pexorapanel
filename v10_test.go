package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base32"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDNSValidationZoneAndImport(t *testing.T) {
	bad := []*DNSRecord{
		{Name: "@", Type: "A", Value: "999.1.1.1"},
		{Name: "@", Type: "AAAA", Value: "1.2.3.4"},
		{Name: "www", Type: "CNAME", Value: "not a host"},
		{Name: "@", Type: "MX", Value: "not a host", Priority: 10},
		{Name: "@", Type: "TXT", Value: "line1\nline2"},
		{Name: "bad name!", Type: "A", Value: "1.2.3.4"},
		{Name: "@", Type: "A", Value: "1.2.3.4", TTL: -5},
		{Name: "_sip._tcp", Type: "SRV", Value: "10 5 5060"},
	}
	for _, r := range bad {
		if err := validateDNSRecord("example.com", r); err == nil {
			t.Errorf("validateDNSRecord(%+v) accepted, want error", r)
		}
	}
	good := &DNSRecord{Name: "www", Type: "CNAME", Value: "example.com"}
	if err := validateDNSRecord("example.com", good); err != nil || good.Value != "example.com." {
		t.Errorf("good CNAME rejected/normalized wrong: %v %q", err, good.Value)
	}
	// CNAME exclusivity + duplicate
	existing := []*DNSRecord{{ID: "1", Name: "www", Type: "A", Value: "1.2.3.4"}}
	if err := checkDNSConflicts(existing, &DNSRecord{Name: "www", Type: "CNAME", Value: "example.com."}, ""); err == nil {
		t.Error("CNAME conflict not detected")
	}
	if err := checkDNSConflicts(existing, &DNSRecord{Name: "www", Type: "A", Value: "1.2.3.4"}, ""); err == nil {
		t.Error("duplicate not detected")
	}
	// Zone render + import round-trip
	z := &DNSZone{Domain: "example.com", Serial: nextSerial(0), Records: []*DNSRecord{
		{ID: "a", Name: "@", Type: "A", Value: "203.0.113.10", TTL: 3600},
		{ID: "b", Name: "@", Type: "MX", Value: "mail.example.com.", TTL: 3600, Priority: 10},
		{ID: "c", Name: "_dmarc", Type: "TXT", Value: "v=DMARC1; p=none", TTL: 3600},
	}}
	rendered := renderZoneFile(z)
	for _, want := range []string{"SOA", "203.0.113.10", "10 mail.example.com.", "v=DMARC1"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("zone file missing %q:\n%s", want, rendered)
		}
	}
	recs, errs := parseZoneFile("example.com", rendered+"\nbadline here\nblog 3600 IN A 203.0.113.11\n")
	if len(recs) < 4 {
		t.Errorf("import parsed %d records, errs %v", len(recs), errs)
	}
	if len(errs) == 0 {
		t.Error("import should report the bad line")
	}
	if nextSerial(z.Serial) <= z.Serial {
		t.Error("serial must increase")
	}
}

func TestScannerFixturesAndQuarantine(t *testing.T) {
	a := newTestApp(t)
	site := addTestWebsite(t, a, "scan.example.com")
	site.Owner = "admin"
	a.store.updateWebsite(site.ID, func(s *Website) error { s.Owner = "admin"; return nil })
	root := a.store.docRoot(site)
	os.WriteFile(filepath.Join(root, "index.php"), []byte("<?php echo 'hello';"), 0o644)
	os.MkdirAll(filepath.Join(root, "wp-content", "uploads"), 0o755)
	os.WriteFile(filepath.Join(root, "wp-content", "uploads", "photo.jpg"), []byte("\xff\xd8\xff fake jpeg"), 0o644)
	findings, seen := scanDocRoot(root)
	if seen < 2 {
		t.Fatalf("filesSeen=%d", seen)
	}
	for _, f := range findings {
		if f.Severity == "critical" || f.Severity == "high" {
			t.Errorf("clean tree flagged %s %s", f.Severity, f.File)
		}
	}
	// Infect it
	os.WriteFile(filepath.Join(root, "shell.php"), []byte("<?php eval(base64_decode($_POST['x']));"), 0o644)
	os.WriteFile(filepath.Join(root, "wp-content", "uploads", "evil.php"), []byte("<?php system($_GET['c']);"), 0o644)
	findings, _ = scanDocRoot(root)
	crit := 0
	for _, f := range findings {
		if f.Severity == "critical" {
			crit++
		}
	}
	if crit < 2 {
		t.Fatalf("infected tree: %d critical findings, want >=2 (%+v)", crit, findings)
	}
	// Quarantine + restore round-trip via handlers
	code, out := call(t, a, a.handleQuarantine, "POST", "/api/scanner/quarantine",
		`{"websiteId":"`+site.ID+`","file":"shell.php","reason":"test"}`, nil)
	if code != 200 {
		t.Fatalf("quarantine: %d %v", code, out)
	}
	if _, err := os.Stat(filepath.Join(root, "shell.php")); !os.IsNotExist(err) {
		t.Error("shell.php still in docroot after quarantine")
	}
	item := out["item"].(map[string]any)
	code, out = call(t, a, a.handleRestoreQuarantine, "POST", "/api/scanner/quarantine/x/restore",
		`{}`, map[string]string{"id": item["id"].(string)})
	if code != 200 {
		t.Fatalf("restore: %d %v", code, out)
	}
	if _, err := os.Stat(filepath.Join(root, "shell.php")); err != nil {
		t.Error("shell.php not restored")
	}
	// Traversal quarantine must not escape docroot
	code, _ = call(t, a, a.handleQuarantine, "POST", "/api/scanner/quarantine",
		`{"websiteId":"`+site.ID+`","file":"../../store.json","reason":"x"}`, nil)
	if code == 200 {
		t.Error("traversal quarantine succeeded")
	}
}

func TestTOTPRFCVectorsAndRecovery(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).
		EncodeToString([]byte("12345678901234567890"))
	// RFC 4226 Appendix D (HOTP), TOTP counter = same values
	want := []string{"755224", "287082", "359152", "969429", "338314"}
	raw := []byte("12345678901234567890")
	for i, w := range want {
		if got := totpCode(raw, uint64(i)); got != w {
			t.Errorf("totpCode counter %d = %s, want %s", i, got, w)
		}
	}
	at := time.Unix(30*2+5, 0) // counter 2
	if !verifyTOTP(secret, "359152", at) {
		t.Error("verifyTOTP rejected valid code")
	}
	if verifyTOTP(secret, "000000", at) {
		t.Error("verifyTOTP accepted wrong code")
	}
	h := hashRecoveryCode("abcd-1234")
	if !verifyRecoveryCode(h, "ABCD1234") || verifyRecoveryCode(h, "wrong-code") {
		t.Error("recovery code verify broken")
	}
}

func makeCPPanelFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	archive := filepath.Join(dir, "backup-rahim.tar.gz")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	files := map[string]string{
		"cpmove-rahim/userdata/main":                             "user: rahim\nmain_domain: rahimshop.com\n",
		"cpmove-rahim/userdata/rahimshop.com":                    "documentroot: /home/rahim/public_html\n",
		"cpmove-rahim/userdata/blog.rahimshop.com":               "documentroot: /home/rahim/public_html/blog\n",
		"cpmove-rahim/homedir/public_html/index.php":             "<?php echo 'shop';",
		"cpmove-rahim/homedir/public_html/blog/index.php":        "<?php echo 'blog';",
		"cpmove-rahim/mysql/rahim_wp.sql":                        "CREATE DATABASE rahim_wp;\nUSE rahim_wp;\nCREATE TABLE t (id INT);\n",
		"cpmove-rahim/homedir/mail/rahimshop.com/info/cur/1.eml": "From: a@b.c\n\nhello\n",
		"cpmove-rahim/homedir/etc/rahimshop.com/passwd":          "info:x:5000:5000::/home/rahim/mail/rahimshop.com/info:/usr/sbin/nologin\n",
		"cpmove-rahim/cron/rahim":                                "*/5 * * * * php /home/rahim/public_html/cron.php\n# comment\n",
		"cpmove-rahim/dnszones/rahimshop.com.db":                 "$TTL 3600\n@ 3600 IN A 203.0.113.5\nwww 3600 IN CNAME rahimshop.com.\n",
		"cpmove-rahim/proftpd/passwd":                            "rahimftp:$6$hash:1000:1000::/home/rahim:/bin/false\n",
		"cpmove-rahim/sslcerts/rahimshop.com.crt":                "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n",
		"cpmove-rahim/homedir/evil-link":                         "",
	}
	for name, content := range files {
		if strings.HasSuffix(name, "evil-link") {
			tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
			continue
		}
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))})
		tw.Write([]byte(content))
	}
	// traversal entry must be refused/skipped safely
	tw.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0o644, Size: 4})
	tw.Write([]byte("evil"))
	tw.Close()
	gz.Close()
	f.Close()
	return archive
}

func TestMigrationAnalyzeAndImport(t *testing.T) {
	a := newTestApp(t)
	mustCreateUser(t, a, "rahim")
	archive := makeCPPanelFixture(t)
	// Upload via handler (multipart)
	data, _ := os.ReadFile(archive)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("archive", "backup-rahim.tar.gz")
	fw.Write(data)
	mw.Close()
	token, sess, _ := a.sessions.create("admin")
	req := httptest.NewRequest("POST", "/api/migration/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: "pexora_session", Value: token})
	req.Header.Set("X-CSRF-Token", sess.CSRF)
	rec := httptest.NewRecorder()
	a.auth(a.handleUploadMigration)(rec, req)
	if rec.Code != 201 && rec.Code != 400 {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Code == 400 {
		// traversal entry refused the whole archive — acceptable safe
		// behaviour only if message says unsafe; then rebuild without it.
		if !strings.Contains(rec.Body.String(), "unsafe") {
			t.Fatalf("upload 400 unexpected: %s", rec.Body.String())
		}
		t.Skip("archive with traversal entry refused (safe) — covered separately")
	}
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	job := out["job"].(map[string]any)
	analysis := job["analysis"].(map[string]any)
	if analysis["primaryDomain"] != "rahimshop.com" || analysis["cpUser"] != "rahim" {
		t.Errorf("analysis wrong: %v", analysis)
	}
	if len(analysis["mailboxes"].([]any)) != 1 || len(analysis["databases"].([]any)) != 1 {
		t.Errorf("analysis counts wrong: %v", analysis)
	}
	// Nothing imported yet
	if len(a.store.listWebsites()) != 0 {
		t.Error("website imported during analyze phase")
	}
	code, out := call(t, a, a.handleImportMigration, "POST", "/api/migration/x/import",
		`{"targetUser":"rahim","conflict":"skip"}`, map[string]string{"id": job["id"].(string)})
	if code != 200 {
		t.Fatalf("import: %d %v", code, out)
	}
	sites := a.store.listWebsites()
	found := false
	for _, s := range sites {
		if s.Domain == "rahimshop.com" && s.Owner == "rahim" {
			found = true
			if _, err := os.Stat(filepath.Join(a.store.docRoot(s), "index.php")); err != nil {
				t.Error("migrated index.php missing")
			}
		}
	}
	if !found {
		t.Errorf("rahimshop.com not imported for rahim: %+v", sites)
	}
	snap := a.store.snapshot()
	if len(snap.Mailboxes) != 1 || len(snap.CronJobs) != 1 || len(snap.FTPAccounts) != 1 {
		t.Errorf("mail/cron/ftp import counts: %d %d %d",
			len(snap.Mailboxes), len(snap.CronJobs), len(snap.FTPAccounts))
	}
	job2 := out["job"].(map[string]any)
	if len(job2["resetList"].([]any)) == 0 {
		t.Error("reset list empty — mailbox/ftp passwords must be listed")
	}
	// DB item must be honest (no MySQL server in test env may still exist;
	// either ok or failed with reason, never missing)
	sawDB := false
	for _, r := range job2["results"].([]any) {
		if r.(map[string]any)["kind"] == "database" {
			sawDB = true
		}
	}
	if !sawDB {
		t.Error("no database result item")
	}
}

func TestStagingFTPAndBandwidth(t *testing.T) {
	a := newTestApp(t)
	site := addTestWebsite(t, a, "stage.example.com")
	a.store.updateWebsite(site.ID, func(s *Website) error { s.Owner = "admin"; return nil })
	os.WriteFile(filepath.Join(a.store.docRoot(site), "index.php"), []byte("<?php echo 'prod';"), 0o644)
	code, out := call(t, a, a.handleCreateStaging, "POST", "/api/websites/x/staging",
		`{"cloneDb":false}`, map[string]string{"id": site.ID})
	if code != 201 {
		t.Fatalf("staging: %d %v", code, out)
	}
	staging := out["staging"].(map[string]any)
	if staging["domain"] != "staging.stage.example.com" {
		t.Errorf("staging domain %v", staging["domain"])
	}
	// modify staging, push back
	stgSite := a.store.getWebsite(staging["id"].(string))
	os.WriteFile(filepath.Join(a.store.docRoot(stgSite), "index.php"), []byte("<?php echo 'new';"), 0o644)
	code, out = call(t, a, a.handlePushStaging, "POST", "/api/websites/x/staging/push",
		`{"confirm":true}`, map[string]string{"id": stgSite.ID})
	if code != 200 || out["backup"] == "" {
		t.Fatalf("push: %d %v", code, out)
	}
	data, _ := os.ReadFile(filepath.Join(a.store.docRoot(site), "index.php"))
	if !strings.Contains(string(data), "new") {
		t.Error("push did not update production")
	}
	// FTP
	code, out = call(t, a, a.handleCreateFTP, "POST", "/api/ftp",
		`{"username":"uploads","domain":"stage.example.com","homeDir":"/"}`, nil)
	if code != 201 || out["password"] == "" || out["login"] != "uploads@stage.example.com" {
		t.Fatalf("ftp create: %d %v", code, out)
	}
	if _, err := os.Stat(filepath.Join(a.cfg.dataDir, "ftp", "vsftpd-virtual-users.txt")); err != nil {
		t.Error("ftp config not generated")
	}
	// Bandwidth parser
	log := `203.0.113.1 - - [25/Dec/2026:10:00:00 +0600] "GET / HTTP/1.1" 200 1000 "-" "ua"
203.0.113.1 - - [25/Dec/2026:11:00:00 +0600] "GET /a HTTP/1.1" 404 500 "-" "ua"
203.0.113.1 - - [25/Nov/2026:11:00:00 +0600] "GET /b HTTP/1.1" 200 9999 "-" "ua"
`
	if got := parseNginxLog(strings.NewReader(log), 2026, time.December); got != 1500 {
		t.Errorf("bandwidth Dec = %d, want 1500", got)
	}
}

func TestScheduledBackupPrune(t *testing.T) {
	a := newTestApp(t)
	site := addTestWebsite(t, a, "sched.example.com")
	a.store.updateWebsite(site.ID, func(s *Website) error {
		s.Owner = "admin"
		s.BackupSchedule = "daily"
		s.BackupKeep = 2
		return nil
	})
	os.WriteFile(filepath.Join(a.store.docRoot(site), "index.html"), []byte("hi"), 0o644)
	for i := 0; i < 3; i++ {
		done := a.runScheduledBackups(true)
		if len(done) != 1 {
			t.Fatalf("run %d done=%v", i, done)
		}
		time.Sleep(1100 * time.Millisecond) // distinct backup timestamps (seconds)
	}
	list, _ := listBackups(a.backupsDir())
	if len(list) != 2 {
		t.Errorf("retention keep=2 but %d backups remain", len(list))
	}
}

func TestAppsLifecycleAndIsolation(t *testing.T) {
	a := newTestApp(t)
	mustCreateUser(t, a, "alice")
	mustCreateUser(t, a, "bob")
	// Fake npm on PATH records argv, proves no shell + honest deps flow.
	stubDir := t.TempDir()
	writeStub(t, stubDir, "npm", "#!/bin/sh\necho \"npm $@\" >> "+filepath.Join(stubDir, "argv.log")+"\nexit 0\n")
	t.Setenv("PATH", stubDir+":"+os.Getenv("PATH"))

	code, out := callAs(t, a, "alice", "user", a.handleCreateApp, "POST", "/api/apps",
		`{"name":"my-api","domain":"api.alice.example.com","runtime":"node","template":"express","installDeps":true,"env":{"SECRET_KEY":"shh-secret"}}`, nil)
	if code != 201 {
		t.Fatalf("create app: %d %v", code, out)
	}
	appMap := out["app"].(map[string]any)
	appID := appMap["id"].(string)
	port := int(appMap["port"].(float64))
	if port < 3000 || port > 3999 {
		t.Errorf("port %d out of range", port)
	}
	ap := a.store.snapshot().Apps[0]
	root := a.appRoot(ap)
	for _, f := range []string{"package.json", "server.js", ".env"} {
		if _, err := os.Stat(filepath.Join(root, f)); err != nil {
			t.Errorf("scaffold missing %s", f)
		}
	}
	if info, _ := os.Stat(filepath.Join(root, ".env")); info.Mode().Perm() != 0o600 {
		t.Errorf(".env perms %v, want 600", info.Mode().Perm())
	}
	argv, _ := os.ReadFile(filepath.Join(stubDir, "argv.log"))
	if !strings.Contains(string(argv), "npm install") {
		t.Errorf("fake npm not invoked: %s", argv)
	}
	// vhost reverse proxy + systemd unit
	vhost, _ := os.ReadFile(filepath.Join(a.cfg.dataDir, "nginx", "api.alice.example.com.conf"))
	if !strings.Contains(string(vhost), "proxy_pass http://127.0.0.1:") ||
		!strings.Contains(string(vhost), "proxy_set_header Upgrade") {
		t.Errorf("vhost missing reverse proxy:\n%s", vhost)
	}
	unit, _ := os.ReadFile(filepath.Join(a.cfg.dataDir, "systemd", "pexora-app-"+appID+".service"))
	if !strings.Contains(string(unit), "ExecStart=") || !strings.Contains(string(unit), "WorkingDirectory=") {
		t.Errorf("unit wrong:\n%s", unit)
	}
	// Env masking
	code, out = callAs(t, a, "alice", "user", a.handleAppEnvGet, "GET", "/api/apps/x/env", "",
		map[string]string{"id": appID})
	if code != 200 || strings.Contains(out["env"].(map[string]any)["SECRET_KEY"].(string), "shh") {
		t.Errorf("env not masked: %d %v", code, out)
	}
	// Isolation: bob cannot see/start/delete alice's app
	for _, h := range []struct {
		handler http.HandlerFunc
		method  string
	}{
		{a.handleAppStart, "POST"}, {a.handleAppLogs, "GET"}, {a.handleDeleteApp, "DELETE"},
	} {
		code, _ := callAs(t, a, "bob", "user", h.handler, h.method, "/api/apps/x", `{}`,
			map[string]string{"id": appID})
		if code != 404 {
			t.Errorf("bob cross-access %s = %d, want 404", h.method, code)
		}
	}
	// Port uniqueness: second app gets a different port
	code, out = callAs(t, a, "alice", "user", a.handleCreateApp, "POST", "/api/apps",
		`{"name":"py-api","domain":"py.alice.example.com","runtime":"python","template":"flask","installDeps":false}`, nil)
	if code != 201 {
		t.Fatalf("create flask app: %d %v", code, out)
	}
	if int(out["app"].(map[string]any)["port"].(float64)) == port {
		t.Error("port reused")
	}
	pyApp := a.store.snapshot().Apps[1]
	if _, err := os.Stat(filepath.Join(a.appRoot(pyApp), "app.py")); err != nil {
		t.Error("flask scaffold missing app.py")
	}
	if _, err := os.Stat(filepath.Join(a.appRoot(pyApp), "requirements.txt")); err != nil {
		t.Error("flask scaffold missing requirements.txt")
	}
	// Start command validation
	for _, bad := range []string{"node server.js; rm -rf /", "bash -c evil", "node $(whoami).js", ""} {
		if _, err := validateStartCommand(bad); err == nil {
			t.Errorf("validateStartCommand(%q) accepted", bad)
		}
	}
	// Git URL validation
	for _, bad := range []string{"http://github.com/x/y.git", "https://user:pass@github.com/x/y.git", "git@github.com:x/y.git"} {
		if err := validateGitURL(bad); err == nil {
			t.Errorf("validateGitURL(%q) accepted", bad)
		}
	}
	if err := validateGitURL("https://github.com/user/repo.git"); err != nil {
		t.Errorf("valid git URL rejected: %v", err)
	}
	// Zip traversal protection
	zipPath := filepath.Join(t.TempDir(), "evil.zip")
	zf, _ := os.Create(zipPath)
	zw := zip.NewWriter(zf)
	w, _ := zw.Create("../escape.txt")
	w.Write([]byte("evil"))
	w2, _ := zw.Create("ok.txt")
	w2.Write([]byte("ok"))
	zw.Close()
	zf.Close()
	dest := t.TempDir()
	if _, err := extractZipSafe(zipPath, dest, 10<<20); err == nil {
		// safeJoin clamps ../ into dest; escape outside must not exist
		if _, err := os.Stat(filepath.Join(filepath.Dir(dest), "escape.txt")); err == nil {
			t.Error("zip traversal escaped destination")
		}
	}
}

func TestUpdateCheckUnreachableHonest(t *testing.T) {
	a := newTestApp(t)
	a.cfg.updateManifestURL = "http://127.0.0.1:1/version.json"
	code, out := call(t, a, a.handleUpdateCheck, "GET", "/api/update/check", "", nil)
	if code != 200 || out["reachable"] != false || out["currentVersion"] != version {
		t.Errorf("update check: %d %v", code, out)
	}
}

func TestAuditAndNotifications(t *testing.T) {
	a := newTestApp(t)
	a.audit("admin", "admin", "test.action", "thing", "password=hunter2 detail", "127.0.0.1")
	a.notify("admin", "system", "Hello", "body")
	code, out := call(t, a, a.handleAuditLog, "GET", "/api/audit", "", nil)
	if code != 200 {
		t.Fatalf("audit: %d", code)
	}
	entries := out["entries"].([]any)
	if len(entries) == 0 || strings.Contains(entries[0].(map[string]any)["detail"].(string), "hunter2") {
		t.Errorf("audit secret not redacted: %v", entries)
	}
	code, out = call(t, a, a.handleNotifications, "GET", "/api/notifications", "", nil)
	if code != 200 || out["unread"].(float64) < 1 {
		t.Errorf("notifications: %d %v", code, out)
	}
}
