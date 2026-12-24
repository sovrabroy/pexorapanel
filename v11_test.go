package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v1.1 WHM-style split: admin accounts sign in only on the admin panel
// (2087), user accounts only on the user panel (2083), with separate
// session cookies so the two panels never overwrite each other.
func TestPanelSplitLoginGate(t *testing.T) {
	a := newTestApp(t)
	mustCreateUser(t, a, "alice")

	login := func(mode, username, password string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/login",
			strings.NewReader(`{"username":"`+username+`","password":"`+password+`"}`))
		req = req.WithContext(context.WithValue(req.Context(), panelModeKey{}, mode))
		rec := httptest.NewRecorder()
		a.handleLogin(rec, req)
		return rec
	}

	// Admin on the user panel: refused with a pointer to 2087.
	if rec := login("user", "admin", "test-admin-password"); rec.Code != http.StatusForbidden {
		t.Fatalf("admin on user panel = %d, want 403 (%s)", rec.Code, rec.Body)
	}
	// User on the admin panel: refused with a pointer to 2083.
	if rec := login("admin", "alice", "user-password-1"); rec.Code != http.StatusForbidden {
		t.Fatalf("user on admin panel = %d, want 403 (%s)", rec.Code, rec.Body)
	}
	// Correct panels: allowed, with panel-specific cookie names.
	rec := login("admin", "admin", "test-admin-password")
	if rec.Code != http.StatusOK {
		t.Fatalf("admin on admin panel = %d (%s)", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Header().Get("Set-Cookie"), "pexora_admin_session=") {
		t.Fatalf("admin login cookie = %q", rec.Header().Get("Set-Cookie"))
	}
	rec = login("user", "alice", "user-password-1")
	if rec.Code != http.StatusOK {
		t.Fatalf("user on user panel = %d (%s)", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Header().Get("Set-Cookie"), "pexora_user_session=") {
		t.Fatalf("user login cookie = %q", rec.Header().Get("Set-Cookie"))
	}
	// Combined mode (PEXORA_ADMIN_ADDR=off) keeps the old behaviour.
	if rec := login("combined", "admin", "test-admin-password"); rec.Code != http.StatusOK {
		t.Fatalf("admin combined = %d (%s)", rec.Code, rec.Body)
	}
}

// File editor: read/write round-trip, binary + traversal refused.
func TestFileEditor(t *testing.T) {
	a := newTestApp(t)
	site := addTestWebsite(t, a, "edit.example.com")
	if err := os.WriteFile(filepath.Join(a.store.docRoot(site), "index.html"),
		[]byte("<h1>Hi</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out := call(t, a, a.handleReadFileContent, "GET",
		"/api/files/content?site="+site.ID+"&path=index.html", "", nil)
	if code != 200 {
		t.Fatalf("read index.html = %d %v", code, out)
	}
	code, out = call(t, a, a.handleWriteFileContent, "PUT", "/api/files/content",
		`{"site":"`+site.ID+`","path":"index.html","content":"<h1>Edited</h1>"}`, nil)
	if code != 200 {
		t.Fatalf("write index.html = %d %v", code, out)
	}
	code, out = call(t, a, a.handleReadFileContent, "GET",
		"/api/files/content?site="+site.ID+"&path=index.html", "", nil)
	if code != 200 || out["content"] != "<h1>Edited</h1>" {
		t.Fatalf("re-read = %d %v", code, out)
	}
	code, _ = call(t, a, a.handleWriteFileContent, "PUT", "/api/files/content",
		`{"site":"`+site.ID+`","path":"../escape.txt","content":"x"}`, nil)
	if code == 200 {
		t.Fatal("traversal write accepted")
	}
}

// Terminal: real shell for admin, cd state, user refused.
func TestTerminalShell(t *testing.T) {
	a := newTestApp(t)
	a.cfg.terminalEnabled = true
	code, out := call(t, a, a.handleTerminal, "POST", "/api/terminal",
		`{"command":"echo hello-pexora"}`, nil)
	if code != 200 || !strings.Contains(out["output"].(string), "hello-pexora") {
		t.Fatalf("echo = %d %v", code, out)
	}
	code, out = call(t, a, a.handleTerminal, "POST", "/api/terminal",
		`{"command":"cd /tmp"}`, nil)
	if code != 200 || out["cwd"] != "/tmp" {
		t.Fatalf("cd = %d %v", code, out)
	}
	code, out = call(t, a, a.handleTerminal, "POST", "/api/terminal",
		`{"command":"pwd","cwd":"/tmp"}`, nil)
	if code != 200 || !strings.Contains(out["output"].(string), "/tmp") {
		t.Fatalf("pwd = %d %v", code, out)
	}
	mustCreateUser(t, a, "bob")
	code, _ = callAs(t, a, "bob", "user", a.handleTerminal, "POST", "/api/terminal",
		`{"command":"id"}`, nil)
	if code != 403 {
		t.Fatalf("user terminal = %d, want 403", code)
	}
}
