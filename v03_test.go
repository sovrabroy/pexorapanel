package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// callAs invokes a handler as a given user/role with session + CSRF.
func callAs(t *testing.T, a *app, username, role string, handler http.HandlerFunc, method, path, body string, pathValues map[string]string) (int, map[string]any) {
	t.Helper()
	token, sess, err := a.sessions.create(username, role)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.AddCookie(&http.Cookie{Name: "pexora_session", Value: token})
	req.Header.Set("X-CSRF-Token", sess.CSRF)
	for k, v := range pathValues {
		req.SetPathValue(k, v)
	}
	rec := httptest.NewRecorder()
	a.auth(handler)(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s %s as %s: non-JSON %q", method, path, username, rec.Body.String())
	}
	return rec.Code, out
}

func mustCreateUser(t *testing.T, a *app, username string) map[string]any {
	t.Helper()
	code, out := call(t, a, a.handleCreateUser, "POST", "/api/users",
		`{"username":"`+username+`","email":"`+username+`@example.com","password":"user-password-1","diskLimitMb":1024}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("create user %s: %d %v", username, code, out)
	}
	return out
}

func TestCronParserAndNextRun(t *testing.T) {
	base := time.Date(2026, 12, 25, 10, 7, 30, 0, time.UTC) // Friday
	cases := []struct {
		schedule, want string
	}{
		{"* * * * *", "2026-12-25 10:08"},
		{"*/5 * * * *", "2026-12-25 10:10"},
		{"0 * * * *", "2026-12-25 11:00"},
		{"30 3 * * *", "2026-12-26 03:30"},
		{"0 0 * * 0", "2026-12-27 00:00"},       // Sunday
		{"0 0 * * 7", "2026-12-27 00:00"},       // 7 = Sunday too
		{"0 9 * * mon-fri", "2026-12-28 09:00"}, // Monday (Fri 10:07 already past 9)
		{"15,45 10 * * *", "2026-12-25 10:15"},
		{"0 0 1 jan *", "2027-01-01 00:00"},
		{"0 0 29 2 *", "2028-02-29 00:00"}, // leap day
		{"@daily", "2026-12-26 00:00"},
		{"@hourly", "2026-12-25 11:00"},
		{"0 0 1 * mon", "2026-12-28 00:00"}, // dom/dow OR: Monday before Jan 1
		{"0 8-18/2 * * *", "2026-12-25 12:00"},
	}
	for _, c := range cases {
		e, err := parseCron(c.schedule)
		if err != nil {
			t.Errorf("parseCron(%q): %v", c.schedule, err)
			continue
		}
		next, ok := e.nextRun(base)
		if !ok {
			t.Errorf("nextRun(%q): no run found", c.schedule)
			continue
		}
		if got := next.Format("2006-01-02 15:04"); got != c.want {
			t.Errorf("nextRun(%q) = %s, want %s", c.schedule, got, c.want)
		}
	}
	for _, bad := range []string{"", "* * * *", "61 * * * *", "* 24 * * *",
		"* * 0 * *", "* * * 13 *", "* * * * 8", "*/0 * * * *", "5-2 * * * *",
		"a b c d e", "* * * * * extra", "@reboot", "0 0 * * mon-fun"} {
		if _, err := parseCron(bad); err == nil {
			t.Errorf("parseCron(%q) accepted, want error", bad)
		}
	}
	if humanCron("*/5 * * * *") != "Every 5 minutes" ||
		humanCron("0 3 * * *") != "Every day at 03:00" {
		t.Errorf("humanCron wrong: %q / %q", humanCron("*/5 * * * *"), humanCron("0 3 * * *"))
	}
}

func TestCronInjectionRejected(t *testing.T) {
	bad := []struct{ label, schedule, command, email string }{
		{"x", "* * * * *", "echo hi\nMAILTO=evil@example.com", ""},
		{"x", "* * * * *", "echo hi\r0 0 * * * rm -rf /", ""},
		{"bad\nlabel", "* * * * *", "echo hi", ""},
		{"x", "* * * * *\nPATH=/tmp", "echo hi", ""},
		{"x", "* * * * *", "echo hi", "a@b.com\nMAILTO=evil@example.com"},
		{"x", "* * * * *", "", ""},
		{"x", "not a schedule", "echo hi", ""},
	}
	for _, b := range bad {
		if _, err := validateCronJob(b.label, b.schedule, b.command, b.email); err == nil {
			t.Errorf("validateCronJob(%q,%q,%q) accepted, want error", b.label, b.schedule, b.command)
		}
	}
	// Rendered crontab: MAILTO only from the dedicated field, disabled = comment.
	jobs := []*CronJob{
		{ID: "1", Owner: "rahim", Label: "backup", Schedule: "0 3 * * *",
			Command: "tar -czf /tmp/x.tgz .", Email: "rahim@example.com", Enabled: true, CreatedAt: "2026-01-01"},
		{ID: "2", Owner: "rahim", Label: "off", Schedule: "* * * * *",
			Command: "echo off", Enabled: false, CreatedAt: "2026-01-02"},
	}
	out := renderCrontab("rahim", jobs)
	for _, want := range []string{"PATH=/usr/local/bin:/usr/bin:/bin",
		"MAILTO=rahim@example.com", "0 3 * * * tar -czf",
		"# disabled: * * * * * echo off"} {
		if !strings.Contains(out, want) {
			t.Errorf("crontab missing %q:\n%s", want, out)
		}
	}
}

func TestUsernameAndLimitValidation(t *testing.T) {
	for _, good := range []string{"rahim", "user_1", "a-b-c", strings.Repeat("x", 32)} {
		if _, err := validatePanelUsername(good); err != nil {
			t.Errorf("username %q rejected: %v", good, err)
		}
	}
	for _, bad := range []string{"", "ab", "1abc", "Root", "root", "admin",
		"www-data", "has space", "semi;colon", strings.Repeat("x", 33), "../etc"} {
		// "Root" lowercases to reserved "root" — must reject.
		if _, err := validatePanelUsername(bad); err == nil {
			t.Errorf("username %q accepted, want error", bad)
		}
	}
	if err := validateLimits(-1, 0); err == nil {
		t.Error("negative disk limit accepted")
	}
	if err := validateLimits(0, 0); err != nil {
		t.Error("unlimited (0,0) rejected")
	}
	// PHP settings ranges.
	if err := defaultPHPSettings().validate(); err != nil {
		t.Error("default PHP settings invalid:", err)
	}
	bad := defaultPHPSettings()
	bad.MemoryLimitMB = 8
	if err := bad.validate(); err == nil {
		t.Error("tiny memory_limit accepted")
	}
	bad = defaultPHPSettings()
	bad.UploadMaxMB, bad.PostMaxMB = 100, 50
	if err := bad.validate(); err == nil {
		t.Error("post_max < upload_max accepted")
	}
}

func TestPoolConfigRendering(t *testing.T) {
	a := newTestApp(t)
	site := addTestWebsite(t, a, "shop.example.com")
	site.Owner = "rahim"
	site.PHPVersion = "8.2"
	conf := a.renderPoolConfig(site)
	for _, want := range []string{
		"[shop_example_com]",
		"listen = /run/php/pexora-shop.example.com-php8.2.sock",
		"user = www-data", // fallback, owner system user not created
		"open_basedir",
		a.store.docRoot(site),
		"memory_limit] = 256M",
		"upload_max_filesize] = 64M",
		"disable_functions",
		"pm = dynamic",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("pool config missing %q:\n%s", want, conf)
		}
	}
	// Vhost must point at the per-site socket, not the generic one.
	vhost := nginxVhost(site, a.store.docRoot(site))
	if !strings.Contains(vhost, "fastcgi_pass unix:/run/php/pexora-shop.example.com-php8.2.sock;") {
		t.Errorf("vhost does not use per-site socket:\n%s", vhost)
	}
	// Suspended vhost serves the suspended page, no docroot.
	susp := nginxVhostSuspended(site, a.store.docRoot(site), true)
	if !strings.Contains(susp, "503") || !strings.Contains(susp, "suspended") ||
		strings.Contains(susp, "fastcgi_pass") {
		t.Errorf("suspended vhost wrong:\n%s", susp)
	}
	// writePoolConfig writes the file and persists status/socket.
	status, _ := a.writePoolConfig(site)
	if _, err := os.Stat(a.poolConfigPath(site)); err != nil {
		t.Fatal("pool file not written:", err)
	}
	fresh := a.store.getWebsite(site.ID)
	if fresh.PoolSocket != "/run/php/pexora-shop.example.com-php8.2.sock" || fresh.PoolStatus != status {
		t.Fatalf("pool status/socket not persisted: %+v", fresh)
	}
}

func TestOwnershipIsolation(t *testing.T) {
	a := newTestApp(t)
	mustCreateUser(t, a, "alice")
	mustCreateUser(t, a, "bob")

	// Alice creates a website, mailbox, cron job, backup.
	code, out := callAs(t, a, "alice", "user", a.handleCreateWebsite, "POST", "/api/websites",
		`{"domain":"alice.example.com","phpVersion":"8.3"}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("alice create website: %d %v", code, out)
	}
	siteID := out["website"].(map[string]any)["id"].(string)
	if out["website"].(map[string]any)["owner"] != "alice" {
		t.Fatalf("website owner wrong: %v", out["website"])
	}
	code, out = callAs(t, a, "alice", "user", a.handleCreateMailbox, "POST", "/api/email/mailboxes",
		`{"address":"info@alice.example.com","generatePassword":true}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("alice create mailbox: %d %v", code, out)
	}
	mailboxID := out["mailbox"].(map[string]any)["id"].(string)
	code, out = callAs(t, a, "alice", "user", a.handleCreateCron, "POST", "/api/cron",
		`{"label":"alice job","schedule":"0 3 * * *","command":"echo alice"}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("alice create cron: %d %v", code, out)
	}
	cronID := out["job"].(map[string]any)["id"].(string)
	code, out = callAs(t, a, "alice", "user", a.handleCreateBackup, "POST", "/api/backups",
		`{"siteId":"`+siteID+`"}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("alice create backup: %d %v", code, out)
	}
	backupName := out["name"].(string)

	// Bob must see none of it and every direct access must 404.
	code, out = callAs(t, a, "bob", "user", a.handleListWebsites, "GET", "/api/websites", "", nil)
	if code != 200 || len(out["websites"].([]any)) != 0 {
		t.Fatalf("bob sees alice websites: %v", out)
	}
	attempts := []struct {
		name    string
		handler http.HandlerFunc
		method  string
		path    string
		body    string
		pv      map[string]string
	}{
		{"update website", a.handleUpdateWebsite, "PATCH", "/api/websites/" + siteID, `{"status":"suspended"}`, map[string]string{"id": siteID}},
		{"delete website", a.handleDeleteWebsite, "DELETE", "/api/websites/" + siteID, "", map[string]string{"id": siteID}},
		{"wordpress", a.handleInstallWordPress, "POST", "/api/websites/" + siteID + "/wordpress", `{}`, map[string]string{"id": siteID}},
		{"files list", a.handleListFiles, "GET", "/api/files?site=" + siteID, "", nil},
		{"file download", a.handleDownloadFile, "GET", "/api/files/download?site=" + siteID + "&path=index.html", "", nil},
		{"backup create", a.handleCreateBackup, "POST", "/api/backups", `{"siteId":"` + siteID + `"}`, nil},
		{"backup download", a.handleDownloadBackup, "GET", "/api/backups/download?name=" + backupName, "", nil},
		{"backup delete", a.handleDeleteBackup, "DELETE", "/api/backups?name=" + backupName, "", nil},
		{"backup restore", a.handleRestoreBackup, "POST", "/api/backups/restore", `{"name":"` + backupName + `","siteId":"` + siteID + `"}`, nil},
		{"mailbox update", a.handleUpdateMailbox, "PATCH", "/api/email/mailboxes/" + mailboxID, `{"status":"suspended"}`, map[string]string{"id": mailboxID}},
		{"mailbox delete", a.handleDeleteMailbox, "DELETE", "/api/email/mailboxes/" + mailboxID, "", map[string]string{"id": mailboxID}},
		{"cron update", a.handleUpdateCron, "PATCH", "/api/cron/" + cronID, `{"enabled":false}`, map[string]string{"id": cronID}},
		{"cron delete", a.handleDeleteCron, "DELETE", "/api/cron/" + cronID, "", map[string]string{"id": cronID}},
		{"cron run", a.handleRunCron, "POST", "/api/cron/" + cronID + "/run", `{}`, map[string]string{"id": cronID}},
		{"ssl self-signed", a.handleSSLSelfSigned, "POST", "/api/websites/" + siteID + "/ssl/self-signed", `{}`, map[string]string{"id": siteID}},
		{"dns records", a.handleDNSRecords, "GET", "/api/email/dns?domain=alice.example.com", "", nil},
		{"db delete", a.handleDeleteDatabase, "DELETE", "/api/databases/alice_db", "", map[string]string{"name": "alice_db"}},
		{"db user delete", a.handleDeleteDBUser, "DELETE", "/api/databases/users/alice_user", "", map[string]string{"name": "alice_user"}},
	}
	// Seed DB ownership records for alice so bob's DB attempts are real.
	a.recordDatabase("alice_db", "alice")
	a.recordDBUser("alice_user", "alice")
	for _, att := range attempts {
		code, out := callAs(t, a, "bob", "user", att.handler, att.method, att.path, att.body, att.pv)
		if code != http.StatusNotFound {
			t.Errorf("bob %s: got %d (%v), want 404", att.name, code, out)
		}
	}
	// Bob's lists are empty; admin sees alice's resources + owner filter works.
	_, out = callAs(t, a, "bob", "user", a.handleListBackups, "GET", "/api/backups", "", nil)
	if len(out["backups"].([]any)) != 0 {
		t.Errorf("bob sees alice backups: %v", out)
	}
	_, out = callAs(t, a, "bob", "user", a.handleListCron, "GET", "/api/cron", "", nil)
	if len(out["jobs"].([]any)) != 0 {
		t.Errorf("bob sees alice cron: %v", out)
	}
	_, out = call(t, a, a.handleListWebsites, "GET", "/api/websites?owner=alice", "", nil)
	if len(out["websites"].([]any)) != 1 {
		t.Errorf("admin owner filter: %v", out)
	}
	// Bob cannot create resources for alice, nor a mailbox on her domain,
	// nor reach admin endpoints.
	code, _ = callAs(t, a, "bob", "user", a.handleCreateWebsite, "POST", "/api/websites",
		`{"domain":"evil.example.com","owner":"alice"}`, nil)
	if code != http.StatusBadRequest {
		t.Errorf("bob create-for-alice: %d, want 400", code)
	}
	code, _ = callAs(t, a, "bob", "user", a.handleCreateMailbox, "POST", "/api/email/mailboxes",
		`{"address":"hack@alice.example.com","generatePassword":true}`, nil)
	if code != http.StatusForbidden {
		t.Errorf("bob mailbox on alice domain: %d, want 403", code)
	}
	for _, h := range []http.HandlerFunc{a.handleListUsers, a.handleServices, a.handleTerminal} {
		code, _ = callAs(t, a, "bob", "user", h, "GET", "/api/x", "", nil)
		if code != http.StatusForbidden {
			t.Errorf("bob admin endpoint: %d, want 403", code)
		}
	}
	// Alice still sees her own.
	_, out = callAs(t, a, "alice", "user", a.handleListWebsites, "GET", "/api/websites", "", nil)
	if len(out["websites"].([]any)) != 1 {
		t.Errorf("alice lost her website: %v", out)
	}
}

func TestSuspendedUserLoginBlockedAndVhost(t *testing.T) {
	a := newTestApp(t)
	mustCreateUser(t, a, "carol")
	code, out := callAs(t, a, "carol", "user", a.handleCreateWebsite, "POST", "/api/websites",
		`{"domain":"carol.example.com"}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("carol website: %d %v", code, out)
	}
	// Login works while active (direct handler, no session needed).
	login := func(user, pass string) (int, map[string]any) {
		req := httptest.NewRequest("POST", "/api/login",
			strings.NewReader(`{"username":"`+user+`","password":"`+pass+`"}`))
		req.RemoteAddr = "10.0.0.9:1234"
		rec := httptest.NewRecorder()
		a.handleLogin(rec, req)
		var o map[string]any
		json.Unmarshal(rec.Body.Bytes(), &o)
		return rec.Code, o
	}
	if code, out := login("carol", "user-password-1"); code != 200 || out["role"] != "user" {
		t.Fatalf("carol login: %d %v", code, out)
	}
	// Admin suspends carol.
	code, _ = call(t, a, a.handleUpdateUser, "PATCH", "/api/users/carol",
		`{"status":"suspended"}`, map[string]string{"username": "carol"})
	if code != 200 {
		t.Fatalf("suspend carol: %d", code)
	}
	if code, out := login("carol", "user-password-1"); code != http.StatusForbidden ||
		!strings.Contains(out["error"].(string), "suspended") {
		t.Fatalf("suspended login: %d %v", code, out)
	}
	// Her vhost now serves the suspended page.
	raw, err := os.ReadFile(filepath.Join(a.cfg.dataDir, "nginx", "carol.example.com.conf"))
	if err != nil || !strings.Contains(string(raw), "suspended") {
		t.Fatalf("suspended vhost not written: %v\n%s", err, raw)
	}
	// Unsuspend restores login + normal vhost.
	call(t, a, a.handleUpdateUser, "PATCH", "/api/users/carol",
		`{"status":"active"}`, map[string]string{"username": "carol"})
	if code, _ := login("carol", "user-password-1"); code != 200 {
		t.Fatalf("unsuspended login: %d", code)
	}
	raw, _ = os.ReadFile(filepath.Join(a.cfg.dataDir, "nginx", "carol.example.com.conf"))
	if strings.Contains(string(raw), "return 503") {
		t.Fatalf("vhost still suspended after unsuspend:\n%s", raw)
	}
}

func TestStoreMigrationV02(t *testing.T) {
	dir := t.TempDir()
	v02 := `{"websites":[{"id":"abc","domain":"old.example.com","phpVersion":"8.3",
		"sslStatus":"not issued","forceHttps":false,"status":"active","createdAt":"2026-12-24T00:00:00Z"}],
		"mailboxes":[{"id":"m1","address":"info@old.example.com","domain":"old.example.com",
		"passwordHash":"{SHA512}x","hashScheme":"SHA512","quotaMb":0,"status":"active","createdAt":"2026-12-24T00:00:00Z"}],
		"forwarders":[],"dkim":[]}`
	if err := os.WriteFile(filepath.Join(dir, "store.json"), []byte(v02), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.migrateOwners("admin"); err != nil {
		t.Fatal(err)
	}
	site := store.getWebsite("abc")
	if site.Owner != "admin" || site.PHPSettings.MemoryLimitMB != 256 {
		t.Fatalf("migration wrong: %+v", site)
	}
	if store.snapshot().Mailboxes[0].Owner != "admin" {
		t.Fatal("mailbox owner not migrated")
	}
	// Idempotent + persisted.
	store2, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if store2.getWebsite("abc").Owner != "admin" {
		t.Fatal("migration not persisted")
	}
}

func TestApplyPathsWithFakeBinaries(t *testing.T) {
	a := newTestApp(t)
	stubDir := stubPATH(t)
	zero := 0
	a.testEUID = &zero
	a.cfg.userHomeBase = filepath.Join(a.cfg.dataDir, "home")
	a.cfg.applyUsers = true
	a.cfg.applyCron = true
	a.cfg.applyPHP = true
	a.cfg.phpFPMDir = filepath.Join(a.cfg.dataDir, "system-pool-{version}")

	// Fake useradd/id/chown/crontab/php-fpm/systemctl logging argv.
	for _, name := range []string{"useradd", "chown", "crontab", "php-fpm8.3", "systemctl"} {
		writeStub(t, stubDir, name, `echo "`+name+` $@" >> "$STUB_LOG"`+"\n")
	}
	// id: fail first (user missing) so useradd runs, succeed after.
	writeStub(t, stubDir, "id", `
echo "id $@" >> "$STUB_LOG"
if [ -f "$STUB_LOG.id-done" ]; then exit 0; fi
touch "$STUB_LOG.id-done"
exit 1
`)

	out := mustCreateUser(t, a, "dave")
	if out["systemUserCreated"] != true {
		t.Fatalf("system user not created via fake useradd: %v", out)
	}
	if _, err := os.Stat(filepath.Join(a.cfg.userHomeBase, "dave", "public_html")); err != nil {
		t.Fatal("home public_html not created:", err)
	}
	// Dave creates website -> pool applied via fake php-fpm -t + systemctl.
	code, wout := callAs(t, a, "dave", "user", a.handleCreateWebsite, "POST", "/api/websites",
		`{"domain":"dave.example.com","phpVersion":"8.3"}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("dave website: %d %v", code, wout)
	}
	if wout["poolStatus"] != "applied" {
		t.Fatalf("pool not applied: %v", wout)
	}
	appliedPool := filepath.Join(a.cfg.dataDir, "system-pool-8.3", "pexora-dave.example.com.conf")
	raw, err := os.ReadFile(appliedPool)
	if err != nil || !strings.Contains(string(raw), "user = dave") {
		t.Fatalf("applied pool wrong (want user=dave): %v\n%s", err, raw)
	}
	// Dave adds cron -> crontab installed via fake crontab -u dave.
	code, cout := callAs(t, a, "dave", "user", a.handleCreateCron, "POST", "/api/cron",
		`{"label":"job","schedule":"0 3 * * *","command":"echo dave"}`, nil)
	if code != http.StatusCreated || cout["crontabApplied"] != true {
		t.Fatalf("cron apply: %d %v", code, cout)
	}
	log := readStubLog(t)
	for _, want := range []string{
		"useradd --create-home", "--user-group dave",
		"php-fpm8.3 -t", "systemctl reload php83-php-fpm",
		"crontab -u dave",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("stub log missing %q:\n%s", want, log)
		}
	}
	if strings.Contains(log, "user-password") {
		t.Fatalf("password leaked into argv log:\n%s", log)
	}
}

func TestCronRunNowAndPresets(t *testing.T) {
	a := newTestApp(t)
	mustCreateUser(t, a, "erin")
	code, out := callAs(t, a, "erin", "user", a.handleCreateCron, "POST", "/api/cron",
		`{"label":"hello","schedule":"*/5 * * * *","command":"echo hello-erin"}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("create cron: %d %v", code, out)
	}
	jobID := out["job"].(map[string]any)["id"].(string)
	if out["job"].(map[string]any)["human"] != "Every 5 minutes" {
		t.Fatalf("human preview wrong: %v", out["job"])
	}
	// Run-now disabled by default: honest 403.
	code, out = callAs(t, a, "erin", "user", a.handleRunCron, "POST",
		"/api/cron/"+jobID+"/run", `{}`, map[string]string{"id": jobID})
	if code != http.StatusForbidden {
		t.Fatalf("run-now while disabled: %d %v", code, out)
	}
	a.cfg.cronRunEnabled = true
	code, out = callAs(t, a, "erin", "user", a.handleRunCron, "POST",
		"/api/cron/"+jobID+"/run", `{}`, map[string]string{"id": jobID})
	if code != 200 || out["exitCode"].(float64) != 0 ||
		!strings.Contains(out["output"].(string), "hello-erin") {
		t.Fatalf("run-now: %d %v", code, out)
	}
	// Presets appear once she has a website; crontab file on disk.
	callAs(t, a, "erin", "user", a.handleCreateWebsite, "POST", "/api/websites",
		`{"domain":"erin.example.com"}`, nil)
	_, out = callAs(t, a, "erin", "user", a.handleListCron, "GET", "/api/cron", "", nil)
	if len(out["presets"].([]any)) != 3 {
		t.Fatalf("presets: %v", out["presets"])
	}
	raw, err := os.ReadFile(a.crontabPath("erin"))
	if err != nil || !strings.Contains(string(raw), "*/5 * * * * echo hello-erin") {
		t.Fatalf("crontab file wrong: %v\n%s", err, raw)
	}
}
