package main

import (
	"bufio"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func (a *app) handleBandwidth(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	type row struct {
		Domain string `json:"domain"`
		Bytes  int64  `json:"bytes"`
	}
	rows := []row{}
	for _, s := range a.store.snapshot().Websites {
		if !a.owns(p, s.Owner) {
			continue
		}
		var total int64
		f, err := os.Open(filepath.Join("/var/log/nginx", s.Domain+".access.log"))
		if err == nil {
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 1024*1024), 1024*1024)
			for sc.Scan() {
				parts := strings.Fields(sc.Text())
				for i, part := range parts {
					if strings.HasPrefix(part, "HTTP/") && i+2 < len(parts) {
						n, _ := strconv.ParseInt(parts[i+2], 10, 64)
						total += n
					}
				}
			}
			f.Close()
		}
		rows = append(rows, row{s.Domain, total})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sites": rows})
}

func (a *app) handleAuditLog(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	entries := a.store.snapshot().AuditLog
	if len(entries) > 200 {
		entries = entries[len(entries)-200:]
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "entries": entries})
}

func (a *app) handleNotifications(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	out := []*Notification{}
	unread := 0
	for _, n := range a.store.snapshot().Notifications {
		if p.isAdmin() || n.Owner == p.Username {
			out = append(out, n)
			if !n.Read {
				unread++
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "notifications": out, "unread": unread})
}

func (a *app) handleMarkNotificationsRead(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	a.store.mutate(func(d *storeData) error {
		for _, n := range d.Notifications {
			if p.isAdmin() || n.Owner == p.Username {
				n.Read = true
			}
		}
		return nil
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *app) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	client := &http.Client{Timeout: 8 * time.Second}
	url := a.cfg.updateManifestURL
	if url == "" {
		url = "https://raw.githubusercontent.com/sovrabroy/pexorapanel/main/version.json"
	}
	resp, err := client.Get(url)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "current": version,
			"currentVersion": version, "reachable": false,
			"latest": version, "updateAvailable": false})
		return
	}
	defer resp.Body.Close()
	var v struct {
		Version   string `json:"version"`
		URL       string `json:"url"`
		Changelog string `json:"changelog"`
	}
	json.NewDecoder(resp.Body).Decode(&v)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "current": version,
		"currentVersion": version, "reachable": true,
		"latest": v.Version, "url": v.URL, "changelog": v.Changelog,
		"updateAvailable": v.Version != "" && v.Version != version})
}

type totpState struct{ Enabled bool }

func (a *app) getTOTP(username string) totpState {
	if username == a.admin.Username {
		return totpState{a.admin.TOTPEnabled}
	}
	if u := a.store.getUser(username); u != nil {
		return totpState{u.TOTPEnabled}
	}
	return totpState{}
}

func hashFTPPPassword(pw string) (string, error) {
	salt, hash, err := hashPassword(pw)
	return salt + ":" + hash, err
}

func (a *app) regenerateFTPConfig() { a.writeFTPUsers() }

func (a *app) bandwidthForDomain(domain string, year int, month time.Month) (int64, error) {
	var total int64
	f, err := os.Open(filepath.Join("/var/log/nginx", domain+".access.log"))
	if err != nil {
		return 0, nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		parts := strings.Fields(sc.Text())
		for i, part := range parts {
			if strings.HasPrefix(part, "HTTP/") && i+2 < len(parts) {
				n, _ := strconv.ParseInt(parts[i+2], 10, 64)
				total += n
			}
		}
	}
	return total, nil
}

func (a *app) runScheduledBackups(force bool) []string {
	now := time.Now()
	done := []string{}
	for _, s := range a.store.snapshot().Websites {
		if force && s.BackupSchedule != "" || s.BackupSchedule == "daily" ||
			(s.BackupSchedule == "weekly" && now.Weekday() == time.Sunday) {
			if name, _, err := createBackup(a.store.docRoot(s), a.backupsDir(), s.Domain); err == nil {
				done = append(done, name)
				if s.BackupKeep > 0 {
					list, _ := listBackups(a.backupsDir())
					mine := []backupEntry{}
					for _, b := range list {
						if strings.HasPrefix(b.Name, s.Domain+"-") {
							mine = append(mine, b)
						}
					}
					for len(mine) > s.BackupKeep {
						os.Remove(filepath.Join(a.backupsDir(), mine[len(mine)-1].Name))
						mine = mine[:len(mine)-1]
					}
				}
			}
		}
	}
	return done
}

func (a *app) generateSystemNotifications() {}

func (a *app) backupSite(s *Website) {
	createBackup(a.store.docRoot(s), a.backupsDir(), s.Domain)
}

func parseNginxLog(rd interface{ Read([]byte) (int, error) }, year int, month time.Month) int64 {
	var total int64
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	mon := month.String()[:3]
	for sc.Scan() {
		line := sc.Text()
		if !strings.Contains(line, "/"+mon+"/"+strconv.Itoa(year)+":") {
			continue
		}
		parts := strings.Fields(line)
		for i, part := range parts {
			if strings.HasPrefix(part, "HTTP/") && i+2 < len(parts) {
				n, _ := strconv.ParseInt(parts[i+2], 10, 64)
				total += n
			}
		}
	}
	return total
}
