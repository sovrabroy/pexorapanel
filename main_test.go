package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPasswordHashing(t *testing.T) {
	salt, hash, err := hashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	rec := &adminRecord{Username: "admin", Salt: salt, Hash: hash, Iterations: pbkdf2Iterations}
	if !verifyPassword(rec, "correct horse battery staple") {
		t.Fatal("correct password rejected")
	}
	if verifyPassword(rec, "wrong password") {
		t.Fatal("wrong password accepted")
	}
	// Known PBKDF2-HMAC-SHA256 vector: password/salt, 1 iteration, 32 bytes.
	got := pbkdf2([]byte("password"), []byte("salt"), 1, 32)
	want := []byte{0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c, 0x43, 0xe7, 0x22, 0x52,
		0x56, 0xc4, 0xf8, 0x37, 0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48,
		0x08, 0x05, 0x98, 0x7c, 0xb7, 0x0b, 0xe1, 0x7b}
	if !bytes.Equal(got, want) {
		t.Fatalf("PBKDF2 vector mismatch: %x", got)
	}
}

func TestAdminFirstRunAndReload(t *testing.T) {
	dir := t.TempDir()
	rec, generated, err := loadOrCreateAdmin(dir, "admin", "")
	if err != nil {
		t.Fatal(err)
	}
	if generated == "" {
		t.Fatal("expected a generated password on first run")
	}
	if !verifyPassword(rec, generated) {
		t.Fatal("generated password does not verify")
	}
	info, err := os.Stat(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("admin.json perms = %v, want 0600", info.Mode().Perm())
	}
	// Second load: no new password, same record.
	rec2, generated2, err := loadOrCreateAdmin(dir, "admin", "ignored-env-password")
	if err != nil {
		t.Fatal(err)
	}
	if generated2 != "" || rec2.Hash != rec.Hash {
		t.Fatal("admin record changed on reload")
	}
	// Env password path.
	dir2 := t.TempDir()
	rec3, gen3, err := loadOrCreateAdmin(dir2, "admin", "my-env-password")
	if err != nil || gen3 != "" || !verifyPassword(rec3, "my-env-password") {
		t.Fatalf("env password path failed: err=%v gen=%q", err, gen3)
	}
}

func TestSessionLifecycle(t *testing.T) {
	s := newSessionStore()
	token, sess, err := s.create("admin")
	if err != nil {
		t.Fatal(err)
	}
	if sess.CSRF == "" || token == "" || token == sess.CSRF {
		t.Fatal("bad token/csrf")
	}
	if s.get(token) == nil {
		t.Fatal("session not found")
	}
	if s.get("bogus") != nil || s.get("") != nil {
		t.Fatal("bogus session accepted")
	}
	s.delete(token)
	if s.get(token) != nil {
		t.Fatal("session survived delete")
	}
}

func TestLoginLimiter(t *testing.T) {
	l := newLoginLimiter()
	for i := 0; i < 5; i++ {
		if !l.allowed("1.2.3.4") {
			t.Fatalf("blocked too early at %d", i)
		}
		l.recordFailure("1.2.3.4")
	}
	if l.allowed("1.2.3.4") {
		t.Fatal("not blocked after 5 failures")
	}
	if !l.allowed("5.6.7.8") {
		t.Fatal("other IP blocked")
	}
	l.reset("1.2.3.4")
	if !l.allowed("1.2.3.4") {
		t.Fatal("reset did not unblock")
	}
}

func TestSafeJoinTraversal(t *testing.T) {
	root := t.TempDir()
	good := []string{"", ".", "index.html", "sub/dir/file.txt", "a/../b.txt"}
	for _, rel := range good {
		joined, err := safeJoin(root, rel)
		if err != nil {
			t.Errorf("safeJoin(%q) error: %v", rel, err)
		}
		if joined != root && !strings.HasPrefix(joined, root+string(os.PathSeparator)) {
			t.Errorf("safeJoin(%q) escaped: %s", rel, joined)
		}
	}
	// Traversal attempts must be clamped inside root, never escape.
	evil := []string{"../etc/passwd", "../../etc/passwd", "/etc/passwd",
		"sub/../../secret", "..\\..\\windows"}
	for _, rel := range evil {
		joined, err := safeJoin(root, rel)
		if err == nil && joined != root &&
			!strings.HasPrefix(joined, root+string(os.PathSeparator)) {
			t.Errorf("safeJoin(%q) escaped root: %s", rel, joined)
		}
	}
	if _, err := safeJoin(root, "a\x00b"); err == nil {
		t.Fatal("NUL byte accepted")
	}
}

func TestDomainValidation(t *testing.T) {
	valid := map[string]string{
		"example.com":         "example.com",
		"Example.COM":         "example.com",
		"shop.example.com.bd": "shop.example.com.bd",
		"my-site.co.uk":       "my-site.co.uk",
		"example.com.":        "example.com",
	}
	for in, want := range valid {
		got, err := validateDomain(in)
		if err != nil || got != want {
			t.Errorf("validateDomain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	invalid := []string{"", "localhost", "https://example.com", "example.com/path",
		"exam ple.com", "-bad.com", "bad-.com", "example.c", "example.123",
		"under_score.com", "example..com", "example.com:8080", "../example.com"}
	for _, in := range invalid {
		if _, err := validateDomain(in); err == nil {
			t.Errorf("validateDomain(%q) accepted, want error", in)
		}
	}
}

func TestStorePersistence(t *testing.T) {
	dir := t.TempDir()
	store, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	site, err := newWebsite("example.com", "8.3")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.addWebsite(site); err != nil {
		t.Fatal(err)
	}
	dup, _ := newWebsite("example.com", "8.2")
	if err := store.addWebsite(dup); err == nil {
		t.Fatal("duplicate domain accepted")
	}
	// Reopen: data must survive.
	store2, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	sites := store2.listWebsites()
	if len(sites) != 1 || sites[0].Domain != "example.com" || sites[0].SSLStatus != "not issued" {
		t.Fatalf("unexpected sites after reopen: %+v", sites)
	}
	updated, err := store2.updateWebsite(site.ID, func(s *Website) error {
		s.Status = "suspended"
		s.PHPVersion = "8.4"
		return nil
	})
	if err != nil || updated.Status != "suspended" || updated.PHPVersion != "8.4" {
		t.Fatalf("update failed: %+v %v", updated, err)
	}
	if _, err := store2.deleteWebsite(site.ID); err != nil {
		t.Fatal(err)
	}
	if len(store2.listWebsites()) != 0 {
		t.Fatal("delete did not persist in memory")
	}
	store3, err := openStore(dir)
	if err != nil || len(store3.listWebsites()) != 0 {
		t.Fatalf("delete did not persist on disk: %v", err)
	}
}

func TestBackupAndRestoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	docRoot := filepath.Join(dir, "public_html")
	os.MkdirAll(filepath.Join(docRoot, "sub"), 0o755)
	os.WriteFile(filepath.Join(docRoot, "index.html"), []byte("hello"), 0o644)
	os.WriteFile(filepath.Join(docRoot, "sub", "a.txt"), []byte("world"), 0o644)
	backupsDir := filepath.Join(dir, "backups")
	name, size, err := createBackup(docRoot, backupsDir, "example.com")
	if err != nil || size == 0 {
		t.Fatalf("createBackup: %v size=%d", err, size)
	}
	// Wipe and restore.
	os.RemoveAll(docRoot)
	os.MkdirAll(docRoot, 0o755)
	path, err := backupPath(backupsDir, name)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	files, err := extractTarGz(f, docRoot, "", 1<<30)
	if err != nil || files != 2 {
		t.Fatalf("restore: files=%d err=%v", files, err)
	}
	raw, err := os.ReadFile(filepath.Join(docRoot, "sub", "a.txt"))
	if err != nil || string(raw) != "world" {
		t.Fatalf("restored content wrong: %q %v", raw, err)
	}
	if _, err := backupPath(backupsDir, "../store.json"); err == nil {
		t.Fatal("backupPath traversal accepted")
	}
	if _, err := backupPath(backupsDir, "evil.sh"); err == nil {
		t.Fatal("non-tar.gz backup name accepted")
	}
}

func TestMetricsSmoke(t *testing.T) {
	m := readMetrics(t.TempDir())
	if m.Hostname == "" || m.CPUCount < 1 || m.PanelVersion != version {
		t.Fatalf("metrics incomplete: %+v", m)
	}
	if m.MemTotalMB <= 0 {
		t.Fatalf("memory not read from /proc: %+v", m)
	}
}
