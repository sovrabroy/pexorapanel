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

// Extract/compress round-trip in File Manager.
func TestExtractCompress(t *testing.T) {
	a := newTestApp(t)
	site := addTestWebsite(t, a, "zip.example.com")
	root := a.store.docRoot(site)
	os.MkdirAll(filepath.Join(root, "folder"), 0o755)
	os.WriteFile(filepath.Join(root, "folder", "a.txt"), []byte("hello"), 0o644)
	code, out := call(t, a, a.handleCompressFile, "POST", "/api/files/compress",
		`{"site":"`+site.ID+`","path":"folder","format":"zip"}`, nil)
	if code != 201 {
		t.Fatalf("compress = %d %v", code, out)
	}
	os.RemoveAll(filepath.Join(root, "folder"))
	code, out = call(t, a, a.handleExtractFile, "POST", "/api/files/extract",
		`{"site":"`+site.ID+`","path":"folder.zip","here":true}`, nil)
	if code != 200 {
		t.Fatalf("extract = %d %v", code, out)
	}
	data, err := os.ReadFile(filepath.Join(root, "folder", "a.txt"))
	if err != nil || string(data) != "hello" {
		t.Fatalf("extracted content = %q err=%v", data, err)
	}
	code, out = call(t, a, a.handleCompressFile, "POST", "/api/files/compress",
		`{"site":"`+site.ID+`","path":"folder","format":"tar.gz"}`, nil)
	if code != 201 {
		t.Fatalf("compress tar.gz = %d %v", code, out)
	}
	code, _ = call(t, a, a.handleExtractFile, "POST", "/api/files/extract",
		`{"site":"`+site.ID+`","path":"folder/a.txt","here":true}`, nil)
	if code == 200 {
		t.Fatal("extract of non-archive accepted")
	}
}

// cPanel-complete File Manager: new file/folder, copy, move, chmod, trash.
func TestFileManagerComplete(t *testing.T) {
	a := newTestApp(t)
	site := addTestWebsite(t, a, "fm.example.com")
	root := a.store.docRoot(site)
	callOK := func(handler func(http.ResponseWriter, *http.Request), path, body string, want int) map[string]any {
		t.Helper()
		code, out := call(t, a, handler, "POST", path, body, nil)
		if code != want {
			t.Fatalf("%s = %d %v, want %d", path, code, out, want)
		}
		return out
	}
	callOK(a.handleNewFolder, "/api/files/new-folder", `{"site":"`+site.ID+`","path":"","name":"docs"}`, 201)
	callOK(a.handleNewFile, "/api/files/new-file", `{"site":"`+site.ID+`","path":"docs","name":"a.txt"}`, 201)
	os.WriteFile(filepath.Join(root, "docs", "a.txt"), []byte("data"), 0o644)
	callOK(a.handleCopyFile, "/api/files/copy", `{"site":"`+site.ID+`","paths":["docs/a.txt"],"dest":""}`, 200)
	if _, err := os.Stat(filepath.Join(root, "a.txt")); err != nil {
		t.Fatal("copy missing")
	}
	callOK(a.handleMoveFile, "/api/files/move", `{"site":"`+site.ID+`","paths":["a.txt"],"dest":"docs"}`, 409) // exists
	callOK(a.handleChmod, "/api/files/chmod", `{"site":"`+site.ID+`","path":"docs/a.txt","mode":"600"}`, 200)
	if info, _ := os.Stat(filepath.Join(root, "docs", "a.txt")); info.Mode().Perm() != 0o600 {
		t.Fatalf("chmod = %o", info.Mode().Perm())
	}
	callOK(a.handleTrashFile, "/api/files/trash", `{"site":"`+site.ID+`","paths":["docs/a.txt"]}`, 200)
	if _, err := os.Stat(filepath.Join(root, "docs", "a.txt")); !os.IsNotExist(err) {
		t.Fatal("trashed file still in docroot")
	}
	code, out := call(t, a, a.handleListTrash, "GET", "/api/files/trash?site="+site.ID, "", nil)
	if code != 200 {
		t.Fatalf("list trash = %d %v", code, out)
	}
	entries := out["entries"].([]any)
	if len(entries) != 1 {
		t.Fatalf("trash entries = %v", entries)
	}
	name := entries[0].(map[string]any)["name"].(string)
	callOK(a.handleRestoreTrash, "/api/files/trash/restore", `{"site":"`+site.ID+`","name":"`+name+`"}`, 200)
	if _, err := os.Stat(filepath.Join(root, "docs", "a.txt")); err != nil {
		t.Fatal("restore missing")
	}
}

// Packages: create, assign to user, count limit enforced, delete guard.
func TestPackages(t *testing.T) {
	a := newTestApp(t)
	code, out := call(t, a, a.handleCreatePackage, "POST", "/api/packages",
		`{"name":"Starter","diskLimitMb":1024,"bandwidthLimitMb":0,"maxWebsites":1,"maxDatabases":2,"maxEmail":3,"maxFtp":1}`, nil)
	if code != 201 {
		t.Fatalf("create package = %d %v", code, out)
	}
	pkgID := out["package"].(map[string]any)["id"].(string)
	code, out = call(t, a, a.handleCreateUser, "POST", "/api/users",
		`{"username":"pkguser","password":"user-password-1","package":"Starter"}`, nil)
	if code != 201 {
		t.Fatalf("create user with package = %d %v", code, out)
	}
	u := a.store.getUser("pkguser")
	if u.Package != "Starter" || u.DiskLimitMB != 1024 {
		t.Fatalf("package not applied: %+v", u)
	}
	if err := a.checkCountLimit("pkguser", "websites"); err != nil {
		t.Fatalf("first website blocked: %v", err)
	}
	site, _ := newWebsite("one.example.com", "8.3")
	site.Owner = "pkguser"
	a.store.mutate(func(d *storeData) error { d.Websites = append(d.Websites, site); return nil })
	if err := a.checkCountLimit("pkguser", "websites"); err == nil {
		t.Fatal("website limit not enforced")
	}
	code, _ = call(t, a, a.handleDeletePackage, "DELETE", "/api/packages/"+pkgID, "", map[string]string{"id": pkgID})
	if code == 200 {
		t.Fatal("assigned package deleted")
	}
}
