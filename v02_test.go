package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// --- helpers ---

func newTestApp(t *testing.T) *app {
	t.Helper()
	dir := t.TempDir()
	for _, sub := range []string{"websites", "nginx", "backups", "ssl", "mail", "mail-config", "dkim"} {
		os.MkdirAll(filepath.Join(dir, sub), 0o755)
	}
	store, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	admin, _, err := loadOrCreateAdmin(dir, "admin", "test-admin-password")
	if err != nil {
		t.Fatal(err)
	}
	return &app{
		cfg: config{
			dataDir: dir, letsencryptDir: filepath.Join(dir, "letsencrypt"),
			mysqlAdminUser: "root", postfixDir: filepath.Join(dir, "postfix"),
			dovecotDir: filepath.Join(dir, "dovecot"),
		},
		store: store, admin: admin,
		sessions: newSessionStore(), limiter: newLoginLimiter(),
	}
}

// call invokes a handler with a valid session + CSRF and decodes JSON.
func call(t *testing.T, a *app, handler http.HandlerFunc, method, path, body string, pathValues map[string]string) (int, map[string]any) {
	t.Helper()
	token, sess, err := a.sessions.create("admin")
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
		t.Fatalf("%s %s: non-JSON response %q", method, path, rec.Body.String())
	}
	return rec.Code, out
}

func addTestWebsite(t *testing.T, a *app, domain string) *Website {
	t.Helper()
	site, err := newWebsite(domain, "8.3")
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(a.store.docRoot(site), 0o755)
	if err := a.store.addWebsite(site); err != nil {
		t.Fatal(err)
	}
	return site
}

// writeStub creates a fake binary on a temp PATH that logs argv.
func writeStub(t *testing.T, dir, name, script string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
}

func stubPATH(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("STUB_LOG", filepath.Join(dir, "argv.log"))
	return dir
}

func readStubLog(t *testing.T) string {
	t.Helper()
	raw, _ := os.ReadFile(os.Getenv("STUB_LOG"))
	return string(raw)
}

// --- unit tests ---

func TestMySQLIdentifierValidation(t *testing.T) {
	for _, good := range []string{"app_db", "WordPress1", "a", strings.Repeat("x", 64)} {
		if _, err := validateMySQLIdent("database", good); err != nil {
			t.Errorf("validateMySQLIdent(%q) rejected: %v", good, err)
		}
	}
	for _, bad := range []string{"", "my-db", "my db", "db;DROP TABLE x", "db`x", "db'x",
		"mysql", "information_schema", "root", strings.Repeat("x", 65), "db.name", "db/x"} {
		if _, err := validateMySQLIdent("database", bad); err == nil {
			t.Errorf("validateMySQLIdent(%q) accepted, want error", bad)
		}
	}
}

func TestSQLBuildersEscaping(t *testing.T) {
	if got := sqlCreateDatabase("app_db"); got !=
		"CREATE DATABASE IF NOT EXISTS `app_db` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;" {
		t.Fatalf("create db SQL: %s", got)
	}
	// Password with quote, backslash and newline must be escaped, not break out.
	got := sqlCreateUser("app_user", "localhost", "p@'ss\\word\n")
	want := `CREATE USER IF NOT EXISTS 'app_user'@'localhost' IDENTIFIED BY 'p@\'ss\\word\n';`
	if got != want {
		t.Fatalf("create user SQL:\n got %s\nwant %s", got, want)
	}
	if got := sqlGrant("u1", "localhost", "db1"); got !=
		"GRANT ALL PRIVILEGES ON `db1`.* TO 'u1'@'localhost';" {
		t.Fatalf("grant SQL: %s", got)
	}
	if got := quoteLiteral("a\x00b"); got != `'a\0b'` {
		t.Fatalf("quoteLiteral NUL: %s", got)
	}
}

func TestDKIMKeygenAndTXT(t *testing.T) {
	a := newTestApp(t)
	rec, err := a.generateDKIM("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Selector != "pexora" || !strings.HasPrefix(rec.PublicTXT, "v=DKIM1; k=rsa; p=") {
		t.Fatalf("bad DKIM record: %+v", rec)
	}
	der, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(rec.PublicTXT, "v=DKIM1; k=rsa; p="))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil || pub == nil {
		t.Fatalf("DKIM public key does not parse: %v", err)
	}
	priv := filepath.Join(a.cfg.dataDir, "dkim", "example.com.pexora.private")
	info, err := os.Stat(priv)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("DKIM private key perms = %v, want 0600", info.Mode().Perm())
	}
	// Second call reuses the same key (DNS stays valid).
	rec2, err := a.generateDKIM("example.com")
	if err != nil || rec2.PublicTXT != rec.PublicTXT {
		t.Fatalf("DKIM not reused: %v", err)
	}
	records, err := a.dnsRecords("example.com")
	if err != nil || len(records) != 5 {
		t.Fatalf("dnsRecords: %v len=%d", err, len(records))
	}
}

func TestSelfSignedCertAndExpiryParse(t *testing.T) {
	certPEM, keyPEM, err := generateSelfSignedCert([]string{"example.com", "www.example.com"}, nil, 90)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "fullchain.pem")
	os.WriteFile(certPath, certPEM, 0o644)
	os.WriteFile(filepath.Join(dir, "privkey.pem"), keyPEM, 0o600)
	info, err := parseCertFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Issuer != "example.com" || info.Expired || info.DaysLeft < 88 || info.DaysLeft > 90 {
		t.Fatalf("cert info wrong: %+v", info)
	}
	if time.Until(info.ExpiresAt) < 89*24*time.Hour {
		t.Fatalf("expiry too soon: %v", info.ExpiresAt)
	}
	// Panel self-signed: generated once, reused, key 0600.
	dataDir := t.TempDir()
	c1, k1, err := ensurePanelSelfSigned(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	c2, _, err := ensurePanelSelfSigned(dataDir)
	if err != nil || c1 != c2 {
		t.Fatalf("panel cert not reused: %v", err)
	}
	if info, _ := os.Stat(k1); info.Mode().Perm() != 0o600 {
		t.Fatalf("panel key perms = %v, want 0600", info.Mode().Perm())
	}
}

func TestVhostHTTPSRendering(t *testing.T) {
	site, _ := newWebsite("example.com", "8.3")
	plain := nginxVhost(site, "/data/websites/example.com/public_html")
	if strings.Contains(plain, "443") || !strings.Contains(plain, "listen 80;") {
		t.Fatalf("plain vhost wrong:\n%s", plain)
	}
	// ForceHTTPS without cert must not render a broken 443 block.
	site.ForceHTTPS = true
	if strings.Contains(nginxVhost(site, "/x"), "443") {
		t.Fatal("443 rendered without certificate")
	}
	site.SSLCertPath = "/etc/letsencrypt/live/example.com/fullchain.pem"
	site.SSLKeyPath = "/etc/letsencrypt/live/example.com/privkey.pem"
	https := nginxVhost(site, "/data/websites/example.com/public_html")
	for _, want := range []string{"listen 443 ssl http2;", "return 301 https://$host$request_uri;",
		"ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;",
		"/.well-known/acme-challenge/", "ssl_protocols TLSv1.2 TLSv1.3;"} {
		if !strings.Contains(https, want) {
			t.Errorf("HTTPS vhost missing %q:\n%s", want, https)
		}
	}
}

func TestMailboxValidationAndHashFallback(t *testing.T) {
	for in, want := range map[string]string{
		"Info@Example.COM":  "info@example.com",
		"a.b-c@shop.com.bd": "a.b-c@shop.com.bd",
	} {
		got, err := validateEmail(in)
		if err != nil || got != want {
			t.Errorf("validateEmail(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "no-at-sign", "a@b", "a b@example.com", "@example.com",
		"a@example", ".a@example.com", "a..b@example.com", "a@exam ple.com"} {
		if _, err := validateEmail(bad); err == nil {
			t.Errorf("validateEmail(%q) accepted, want error", bad)
		}
	}
	// Empty PATH: no doveadm/openssl -> honest {SHA512} fallback.
	t.Setenv("PATH", t.TempDir())
	hash, scheme, err := hashMailboxPassword(context.Background(), "mailbox-password-1")
	if err != nil || !strings.HasPrefix(hash, "{SHA512}") || !strings.Contains(scheme, "fallback") {
		t.Fatalf("fallback hash: %q %q %v", hash, scheme, err)
	}
	if _, _, err := hashMailboxPassword(context.Background(), "short"); err == nil {
		t.Fatal("short mailbox password accepted")
	}
}

// --- fake-binary integration tests ---

func TestCertbotFlowWithFakeBinary(t *testing.T) {
	a := newTestApp(t)
	site := addTestWebsite(t, a, "example.com")
	stubDir := stubPATH(t)
	// Fixture cert the stub "issues".
	certPEM, keyPEM, err := generateSelfSignedCert([]string{"example.com"}, nil, 90)
	if err != nil {
		t.Fatal(err)
	}
	certSrc := filepath.Join(stubDir, "fixture.crt")
	keySrc := filepath.Join(stubDir, "fixture.key")
	os.WriteFile(certSrc, certPEM, 0o644)
	os.WriteFile(keySrc, keyPEM, 0o600)
	t.Setenv("STUB_CERT_SRC", certSrc)
	t.Setenv("STUB_KEY_SRC", keySrc)
	t.Setenv("STUB_LE_DIR", a.cfg.letsencryptDir)
	writeStub(t, stubDir, "certbot", `
echo "certbot $@" >> "$STUB_LOG"
domain=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--cert-name" ]; then domain="$arg"; fi
  prev="$arg"
done
mkdir -p "$STUB_LE_DIR/live/$domain"
cp "$STUB_CERT_SRC" "$STUB_LE_DIR/live/$domain/fullchain.pem"
cp "$STUB_KEY_SRC" "$STUB_LE_DIR/live/$domain/privkey.pem"
echo "Successfully received certificate."
`)

	code, resp := call(t, a, a.handleSSLIssueLetsEncrypt, "POST",
		"/api/websites/"+site.ID+"/ssl/letsencrypt",
		`{"email":"admin@example.com"}`, map[string]string{"id": site.ID})
	if code != 200 {
		t.Fatalf("LE issue: code=%d resp=%v", code, resp)
	}
	cert := resp["certificate"].(map[string]any)
	if cert["status"] != "active" || cert["type"] != "letsencrypt" || cert["issuer"] != "example.com" {
		t.Fatalf("cert view wrong: %v", cert)
	}
	log := readStubLog(t)
	for _, want := range []string{"certonly --webroot", "-d example.com", "-d example.com --cert-name",
		"--cert-name example.com", "-m admin@example.com", "--agree-tos"} {
		if !strings.Contains(log, want) {
			t.Errorf("certbot argv missing %q; log: %s", want, log)
		}
	}

	// Force HTTPS now renders the 443 vhost on disk.
	code, resp = call(t, a, a.handleSSLForceHTTPS, "POST",
		"/api/websites/"+site.ID+"/ssl/force-https",
		`{"enabled":true}`, map[string]string{"id": site.ID})
	if code != 200 {
		t.Fatalf("force https: code=%d resp=%v", code, resp)
	}
	vhost, _ := os.ReadFile(filepath.Join(a.cfg.dataDir, "nginx", "example.com.conf"))
	if !strings.Contains(string(vhost), "listen 443 ssl http2;") ||
		!strings.Contains(string(vhost), "return 301 https://") {
		t.Fatalf("vhost not HTTPS:\n%s", vhost)
	}

	// Renew + delete.
	code, _ = call(t, a, a.handleSSLRenew, "POST",
		"/api/websites/"+site.ID+"/ssl/renew", `{}`, map[string]string{"id": site.ID})
	if code != 200 || !strings.Contains(readStubLog(t), "renew --cert-name example.com") {
		t.Fatalf("renew failed code=%d log=%s", code, readStubLog(t))
	}
	code, resp = call(t, a, a.handleSSLDelete, "DELETE",
		"/api/websites/"+site.ID+"/ssl", "", map[string]string{"id": site.ID})
	if code != 200 || resp["certificate"].(map[string]any)["status"] != "not issued" {
		t.Fatalf("ssl delete: code=%d resp=%v", code, resp)
	}
	// Force HTTPS without cert is refused honestly.
	code, _ = call(t, a, a.handleSSLForceHTTPS, "POST",
		"/api/websites/"+site.ID+"/ssl/force-https",
		`{"enabled":true}`, map[string]string{"id": site.ID})
	if code != 400 {
		t.Fatalf("force https without cert: code=%d, want 400", code)
	}
}

func TestCertbotMissingHonestError(t *testing.T) {
	a := newTestApp(t)
	site := addTestWebsite(t, a, "example.com")
	t.Setenv("PATH", t.TempDir()) // no certbot anywhere
	code, resp := call(t, a, a.handleSSLIssueLetsEncrypt, "POST",
		"/api/websites/"+site.ID+"/ssl/letsencrypt", `{}`, map[string]string{"id": site.ID})
	if code != 502 || !strings.Contains(resp["error"].(string), "certbot is not installed") {
		t.Fatalf("missing certbot: code=%d resp=%v", code, resp)
	}
	if a.store.getWebsite(site.ID).SSLStatus != "not issued" {
		t.Fatal("SSL status faked active without certbot")
	}
}

func fakeMySQL(t *testing.T) string {
	t.Helper()
	stubDir := stubPATH(t)
	t.Setenv("STUB_SQL_LOG", filepath.Join(stubDir, "sql.log"))
	writeStub(t, stubDir, "mariadb", `
echo "mariadb $@" >> "$STUB_LOG"
sql=$(cat)
printf '%s\n---\n' "$sql" >> "$STUB_SQL_LOG"
case "$sql" in
  *"SCHEMA_PRIVILEGES"*) printf "'app_user'@'localhost'\tapp_db\n" ;;
  *"SELECT VERSION"*) echo "10.11.6-MariaDB" ;;
  *"information_schema.SCHEMATA"*) echo "app_db" ;;
  *"mysql.user"*) printf "app_user\tlocalhost\n" ;;
esac
exit 0
`)
	return stubDir
}

func TestMySQLFlowWithFakeBinary(t *testing.T) {
	a := newTestApp(t)
	a.cfg.mysqlAdminPassword = "admin-secret-pw"
	stubDir := fakeMySQL(t)

	code, resp := call(t, a, a.handleCreateDatabase, "POST", "/api/databases",
		`{"name":"app_db","createUser":true,"generatePassword":true}`, nil)
	if code != 201 || resp["database"] != "app_db" || resp["username"] != "app_db" {
		t.Fatalf("create db: code=%d resp=%v", code, resp)
	}
	userPassword, _ := resp["password"].(string)
	if len(userPassword) < 8 {
		t.Fatalf("generated password missing: %v", resp)
	}
	argvLog := readStubLog(t)
	if strings.Contains(argvLog, "admin-secret-pw") || strings.Contains(argvLog, userPassword) {
		t.Fatalf("password leaked into argv log: %s", argvLog)
	}
	if !strings.Contains(argvLog, "--defaults-extra-file=") {
		t.Fatalf("defaults-extra-file not used: %s", argvLog)
	}
	sqlLog, _ := os.ReadFile(filepath.Join(stubDir, "sql.log"))
	for _, want := range []string{"CREATE DATABASE IF NOT EXISTS `app_db`",
		"CREATE USER IF NOT EXISTS 'app_db'@'localhost'",
		"GRANT ALL PRIVILEGES ON `app_db`.* TO 'app_db'@'localhost'"} {
		if !strings.Contains(string(sqlLog), want) {
			t.Errorf("SQL log missing %q:\n%s", want, sqlLog)
		}
	}

	// Status lists from stub output.
	code, resp = call(t, a, a.handleDatabasesStatus, "GET", "/api/databases", "", nil)
	if code != 200 || resp["available"] != true || resp["detail"] != "10.11.6-MariaDB" {
		t.Fatalf("db status: code=%d resp=%v", code, resp)
	}
	// Grant, password change, deletes.
	code, _ = call(t, a, a.handleDBGrant, "POST", "/api/databases/grant",
		`{"username":"app_user","database":"app_db"}`, nil)
	if code != 200 {
		t.Fatalf("grant code=%d", code)
	}
	code, resp = call(t, a, a.handleDBUserPassword, "POST",
		"/api/databases/users/app_user/password", `{"generatePassword":true}`,
		map[string]string{"name": "app_user"})
	if code != 200 || resp["password"] == "" {
		t.Fatalf("password change: code=%d resp=%v", code, resp)
	}
	code, _ = call(t, a, a.handleDeleteDBUser, "DELETE",
		"/api/databases/users/app_user", "", map[string]string{"name": "app_user"})
	if code != 200 {
		t.Fatalf("delete user code=%d", code)
	}
	code, _ = call(t, a, a.handleDeleteDatabase, "DELETE",
		"/api/databases/app_db", "", map[string]string{"name": "app_db"})
	if code != 200 {
		t.Fatalf("delete db code=%d", code)
	}
	// Injection attempt in name is rejected before any exec.
	code, _ = call(t, a, a.handleCreateDatabase, "POST", "/api/databases",
		`{"name":"x; DROP DATABASE mysql"}`, nil)
	if code != 400 {
		t.Fatalf("injection name: code=%d, want 400", code)
	}
}

func TestMySQLMissingHonestError(t *testing.T) {
	a := newTestApp(t)
	t.Setenv("PATH", t.TempDir())
	code, resp := call(t, a, a.handleDatabasesStatus, "GET", "/api/databases", "", nil)
	if code != 200 || resp["available"] != false {
		t.Fatalf("db status without mysql: code=%d resp=%v", code, resp)
	}
	code, resp = call(t, a, a.handleCreateDatabase, "POST", "/api/databases",
		`{"name":"app_db"}`, nil)
	if code != 502 || !strings.Contains(resp["error"].(string), "not installed") {
		t.Fatalf("create db without mysql: code=%d resp=%v", code, resp)
	}
}

func TestMailboxFlowWithFakeDoveadmAndPostmap(t *testing.T) {
	a := newTestApp(t)
	stubDir := stubPATH(t)
	writeStub(t, stubDir, "doveadm", `
echo "doveadm $@" >> "$STUB_LOG"
cat > /dev/null
echo '{SHA512-CRYPT}$6$stubsalt$stubhashvalue'
`)
	writeStub(t, stubDir, "postmap", `echo "postmap $@" >> "$STUB_LOG"`)
	writeStub(t, stubDir, "postconf", `echo "postconf $@" >> "$STUB_LOG"`)
	writeStub(t, stubDir, "doveconf", `echo "doveconf $@" >> "$STUB_LOG"`)

	code, resp := call(t, a, a.handleCreateMailbox, "POST", "/api/email/mailboxes",
		`{"address":"Info@Example.com","generatePassword":true,"quotaMb":512}`, nil)
	if code != 201 {
		t.Fatalf("create mailbox: code=%d resp=%v", code, resp)
	}
	if resp["password"] == "" || resp["password"] == nil {
		t.Fatalf("generated mailbox password not shown once: %v", resp)
	}
	if strings.Contains(readStubLog(t), resp["password"].(string)) {
		t.Fatal("mailbox password leaked into doveadm argv")
	}
	mb := resp["mailbox"].(map[string]any)
	if mb["address"] != "info@example.com" || mb["hashScheme"] != "SHA512-CRYPT (doveadm)" {
		t.Fatalf("mailbox view wrong: %v", mb)
	}
	if _, leaked := mb["passwordHash"]; leaked {
		t.Fatal("password hash exposed in API response")
	}
	// Maildir + generated config exist; dovecot-users is 0600.
	if _, err := os.Stat(filepath.Join(a.mailboxDir("info@example.com"), "Maildir", "cur")); err != nil {
		t.Fatalf("Maildir not created: %v", err)
	}
	usersPath := filepath.Join(a.cfg.dataDir, "mail-config", "dovecot-users")
	info, err := os.Stat(usersPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("dovecot-users perms: %v %v", info, err)
	}
	usersRaw, _ := os.ReadFile(usersPath)
	if !strings.Contains(string(usersRaw), "info@example.com:{SHA512-CRYPT}$6$stubsalt$stubhashvalue:5000:5000::") {
		t.Fatalf("dovecot-users content wrong:\n%s", usersRaw)
	}
	vmaps, _ := os.ReadFile(filepath.Join(a.cfg.dataDir, "mail-config", "virtual_mailbox_maps"))
	if !strings.Contains(string(vmaps), "info@example.com example.com/info/Maildir/") {
		t.Fatalf("virtual_mailbox_maps wrong:\n%s", vmaps)
	}

	// Forwarder + DNS records.
	code, resp = call(t, a, a.handleCreateForwarder, "POST", "/api/email/forwarders",
		`{"source":"sales@example.com","dest":"owner@gmail.com"}`, nil)
	if code != 201 {
		t.Fatalf("forwarder: code=%d resp=%v", code, resp)
	}
	fwdID := resp["forwarder"].(map[string]any)["id"].(string)
	valias, _ := os.ReadFile(filepath.Join(a.cfg.dataDir, "mail-config", "virtual_alias_maps"))
	if !strings.Contains(string(valias), "sales@example.com owner@gmail.com") {
		t.Fatalf("virtual_alias_maps wrong:\n%s", valias)
	}
	code, resp = call(t, a, a.handleDNSRecords, "GET", "/api/email/dns?domain=example.com", "", nil)
	if code != 200 || len(resp["records"].([]any)) != 5 {
		t.Fatalf("dns records: code=%d resp=%v", code, resp)
	}
	code, _ = call(t, a, a.handleDeleteForwarder, "DELETE",
		"/api/email/forwarders/"+fwdID, "", map[string]string{"id": fwdID})
	if code != 200 {
		t.Fatalf("delete forwarder code=%d", code)
	}

	// Apply mode: copies to system dirs + postmap runs.
	a.cfg.applyMail = true
	applied, msg := a.regenerateMailConfig()
	if !applied {
		t.Fatalf("apply mail failed: %s", msg)
	}
	if _, err := os.Stat(filepath.Join(a.cfg.postfixDir, "virtual_mailbox_maps")); err != nil {
		t.Fatalf("applied postfix map missing: %v", err)
	}
	if !strings.Contains(readStubLog(t), "postmap "+filepath.Join(a.cfg.postfixDir, "virtual_mailbox_maps")) {
		t.Fatalf("postmap not run; log: %s", readStubLog(t))
	}
	_ = stubDir
}

func TestWordPressDBProvisionWithFakeMySQL(t *testing.T) {
	a := newTestApp(t)
	fakeMySQL(t)
	site := addTestWebsite(t, a, "shop.example.com")
	docRoot := a.store.docRoot(site)
	sample := "<?php define('DB_NAME','database_name_here'); define('DB_USER','username_here');" +
		" define('DB_PASSWORD','password_here'); define('DB_HOST','localhost');" +
		" define('AUTH_KEY','put your unique phrase here'); define('SECURE_AUTH_KEY','put your unique phrase here');"
	os.WriteFile(filepath.Join(docRoot, "wp-config-sample.php"), []byte(sample), 0o644)

	creds, err := a.provisionWordPressDB(context.Background(), site)
	if err != nil {
		t.Fatal(err)
	}
	if creds["database"] != "wp_shop_example_com" || creds["password"] == "" {
		t.Fatalf("wp creds wrong: %v", creds)
	}
	config, err := os.ReadFile(filepath.Join(docRoot, "wp-config.php"))
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"database_name_here", "username_here", "password_here",
		"put your unique phrase here"} {
		if strings.Contains(string(config), gone) {
			t.Errorf("wp-config still contains placeholder %q", gone)
		}
	}
	if !strings.Contains(string(config), "wp_shop_example_com") {
		t.Errorf("wp-config missing db name:\n%s", config)
	}
}
