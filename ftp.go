package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (a *app) writeFTPUsers() {
	var b strings.Builder
	for _, f := range a.store.snapshot().FTPAccounts {
		if f.Status == "active" {
			b.WriteString(f.Username + ":" + f.PasswordHash + "\n")
		}
	}
	dir := filepath.Join(a.cfg.dataDir, "ftp")
	os.MkdirAll(dir, 0o750)
	os.WriteFile(filepath.Join(dir, "vsftpd-virtual-users.txt"), []byte(b.String()), 0o600)
}

func (a *app) handleListFTP(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	out := []map[string]any{}
	for _, f := range a.store.snapshot().FTPAccounts {
		if a.owns(p, f.Owner) {
			out = append(out, map[string]any{"id": f.ID, "owner": f.Owner,
				"username": f.Username, "domain": f.Domain, "homeDir": f.HomeDir,
				"status": f.Status, "createdAt": f.CreatedAt})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "accounts": out,
		"note": "FTP server: vsftpd on port 21 (passive 40000-40100)."})
}

func (a *app) handleCreateFTP(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var body struct {
		Username string `json:"username"`
		Domain   string `json:"domain"`
		HomeDir  string `json:"homeDir"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Username == "" || body.Domain == "" {
		writeError(w, http.StatusBadRequest, "username and domain required")
		return
	}
	pass, _ := generatePassword()
	salt, hash, _ := hashPassword(pass)
	id, _ := randomToken(8)
	acct := &FTPAccount{ID: id, Owner: p.Username, Username: body.Username,
		Domain: body.Domain, HomeDir: body.HomeDir, PasswordHash: salt + ":" + hash,
		Status: "active", CreatedAt: time.Now().UTC().Format(time.RFC3339)}
	err := a.store.mutate(func(d *storeData) error {
		d.FTPAccounts = append(d.FTPAccounts, acct)
		return nil
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.writeFTPUsers()
	a.audit(p.Username, p.Role, "ftp.create", body.Username, "", clientIP(r))
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "account": acct,
		"password": pass, "login": body.Username + "@" + body.Domain, "message": "FTP account created — password shown once."})
}

func (a *app) handleDeleteFTP(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	id := r.PathValue("id")
	a.store.mutate(func(d *storeData) error {
		kept := d.FTPAccounts[:0]
		for _, f := range d.FTPAccounts {
			if f.ID != id || !a.owns(p, f.Owner) {
				kept = append(kept, f)
			}
		}
		d.FTPAccounts = kept
		return nil
	})
	a.writeFTPUsers()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "FTP account deleted"})
}
