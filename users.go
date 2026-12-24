package main

// Multi-user accounts (v0.3): admin + panel users with strict ownership
// isolation. No hosting packages — disk/bandwidth limits are set directly
// per user (0 = unlimited). Bandwidth counted from nginx logs (v1.0).
// accounting yet) and the UI/README say so honestly.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// --- Principal / ownership helpers ---

type principal struct {
	Username string
	Role     string // admin | user
}

func (p principal) isAdmin() bool { return p.Role == "admin" }

// owns reports whether the principal may access a resource owned by owner.
// Empty owner = pre-v0.3 record = admin-owned.
func (a *app) owns(p principal, owner string) bool {
	if p.isAdmin() {
		return true
	}
	if owner == "" {
		owner = a.admin.Username
	}
	return owner == p.Username
}

func (a *app) principal(r *http.Request) principal {
	sess := a.sessionOf(r)
	if sess == nil {
		return principal{}
	}
	role := sess.Role
	if role == "" {
		if sess.Username == a.admin.Username {
			role = "admin"
		} else {
			role = "user"
		}
	}
	return principal{Username: sess.Username, Role: role}
}

// requireAdmin writes 403 and returns false for non-admin principals.
func (a *app) requireAdmin(w http.ResponseWriter, r *http.Request) (principal, bool) {
	p := a.principal(r)
	if !p.isAdmin() {
		writeError(w, http.StatusForbidden, "admin access required")
		return p, false
	}
	return p, true
}

// visibleWebsites returns sites the principal may see, honouring the
// admin-only ?owner= filter.
func (a *app) visibleWebsites(r *http.Request) []*Website {
	p := a.principal(r)
	ownerFilter := ""
	if p.isAdmin() {
		ownerFilter = r.URL.Query().Get("owner")
	}
	out := []*Website{}
	for _, s := range a.store.listWebsites() {
		if !a.owns(p, s.Owner) {
			continue
		}
		if ownerFilter != "" && s.Owner != ownerFilter {
			continue
		}
		out = append(out, s)
	}
	return out
}

// websiteFor returns the site only if the principal owns it (or is admin).
// Cross-user access looks exactly like "not found" (404, no existence leak).
func (a *app) websiteFor(r *http.Request, id string) *Website {
	site := a.store.getWebsite(id)
	if site == nil || !a.owns(a.principal(r), site.Owner) {
		return nil
	}
	return site
}

// ownerSuspended reports whether a site's owner account is suspended.
func (a *app) ownerSuspended(owner string) bool {
	if owner == "" || owner == a.admin.Username {
		return false
	}
	u := a.store.getUser(owner)
	return u != nil && u.Status == "suspended"
}

// resolveOwner decides resource ownership on create: the principal, unless
// an admin explicitly assigns another existing active user.
func (a *app) resolveOwner(p principal, requested string) (string, error) {
	if requested == "" || requested == p.Username {
		return p.Username, nil
	}
	if !p.isAdmin() {
		return "", errors.New("only the admin can create resources for another user")
	}
	if requested == a.admin.Username {
		return requested, nil
	}
	u := a.store.getUser(requested)
	if u == nil {
		return "", fmt.Errorf("user %q does not exist", requested)
	}
	if u.Status == "suspended" {
		return "", fmt.Errorf("user %q is suspended", requested)
	}
	return requested, nil
}

// ownsDomain: admin always; a user only for domains of their own websites
// (mail/DNS for a domain you do not host here is not allowed).
func (a *app) ownsDomain(p principal, domain string) bool {
	if p.isAdmin() {
		return true
	}
	for _, s := range a.store.listWebsites() {
		if s.Domain == domain && a.owns(p, s.Owner) {
			return true
		}
	}
	return false
}

// --- Validation ---

var panelUsernameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{2,31}$`)

var reservedUsernames = map[string]bool{
	"root": true, "admin": true, "www-data": true, "nginx": true,
	"mysql": true, "mariadb": true, "postfix": true, "dovecot": true,
	"pexorapanel": true, "vmail": true, "nobody": true, "daemon": true,
	"systemd": true, "ubuntu": true,
}

func validatePanelUsername(raw string) (string, error) {
	u := strings.ToLower(strings.TrimSpace(raw))
	if !panelUsernameRe.MatchString(u) {
		return "", errors.New("username must be 3-32 characters: start with a letter, then letters, digits, - or _")
	}
	if reservedUsernames[u] {
		return "", fmt.Errorf("username %q is reserved", u)
	}
	return u, nil
}

func validateLimits(diskMB, bandwidthMB int64) error {
	if diskMB < 0 || bandwidthMB < 0 {
		return errors.New("limits cannot be negative (0 = unlimited)")
	}
	if diskMB > 10*1024*1024 || bandwidthMB > 100*1024*1024 {
		return errors.New("limit is unrealistically large")
	}
	return nil
}

// --- Usage ---

func dirSizeBytes(root string) int64 {
	var total int64
	filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	return total
}

type userUsage struct {
	DiskUsedBytes int64  `json:"diskUsedBytes"`
	DiskLimitMB   int64  `json:"diskLimitMb"`
	BandwidthMB   int64  `json:"bandwidthLimitMb"`
	BandwidthUsed int64  `json:"bandwidthUsedBytes"`
	BandwidthNote string `json:"bandwidthNote"`
	Websites      int    `json:"websites"`
	Databases     int    `json:"databases"`
	Mailboxes     int    `json:"mailboxes"`
	Forwarders    int    `json:"forwarders"`
	CronJobs      int    `json:"cronJobs"`
	Backups       int    `json:"backups"`
}

// usageFor computes real disk usage from owned docroots + maildirs +
// backups of owned domains, and resource counts vs limits.
func (a *app) usageFor(username string) userUsage {
	data := a.store.snapshot()
	u := userUsage{BandwidthNote: "bandwidth counted from nginx access logs for the current month when logs exist"}
	ownedDomains := map[string]bool{}
	for _, s := range data.Websites {
		if s.Owner == username || (s.Owner == "" && username == a.admin.Username) {
			u.Websites++
			ownedDomains[s.Domain] = true
			u.DiskUsedBytes += dirSizeBytes(a.store.siteDir(s))
		}
	}
	for _, m := range data.Mailboxes {
		if m.Owner == username {
			u.Mailboxes++
			u.DiskUsedBytes += dirSizeBytes(a.mailboxDir(m.Address))
		}
	}
	for _, f := range data.Forwarders {
		if f.Owner == username {
			u.Forwarders++
		}
	}
	for _, j := range data.CronJobs {
		if j.Owner == username {
			u.CronJobs++
		}
	}
	for _, d := range data.Databases {
		if d.Owner == username {
			u.Databases++
		}
	}
	if backups, err := listBackups(a.backupsDir()); err == nil {
		for _, b := range backups {
			for domain := range ownedDomains {
				if strings.HasPrefix(b.Name, domain+"-") {
					u.Backups++
					u.DiskUsedBytes += b.Size
				}
			}
		}
	}
	{
		now := time.Now().UTC()
		for domain := range ownedDomains {
			b, _ := a.bandwidthForDomain(domain, now.Year(), now.Month())
			u.BandwidthUsed += b
		}
	}
	if rec := a.store.getUser(username); rec != nil {
		u.DiskLimitMB = rec.DiskLimitMB
		u.BandwidthMB = rec.BandwidthLimitMB
	}
	return u
}

// checkDiskLimit blocks creates when the owner is already over their disk
// limit. Admin/unlimited always pass. Honest error, no silent failure.
func (a *app) checkDiskLimit(owner string) error {
	if owner == a.admin.Username {
		return nil
	}
	rec := a.store.getUser(owner)
	if rec == nil || rec.DiskLimitMB == 0 {
		return nil
	}
	used := a.usageFor(owner).DiskUsedBytes
	limit := rec.DiskLimitMB * 1024 * 1024
	if used >= limit {
		return fmt.Errorf("disk limit reached for %s (%d MB used of %d MB) — delete files/backups or ask the admin to raise the limit",
			owner, used/(1024*1024), rec.DiskLimitMB)
	}
	return nil
}

func userView(a *app, u *PanelUser) map[string]any {
	return map[string]any{
		"id": u.ID, "username": u.Username, "email": u.Email,
		"role": u.Role, "status": u.Status,
		"diskLimitMb": u.DiskLimitMB, "bandwidthLimitMb": u.BandwidthLimitMB, "package": u.Package,
		"systemStatus": u.SystemStatus, "createdAt": u.CreatedAt,
		"usage": a.usageFor(u.Username),
	}
}

// --- Linux system user plan / apply ---

func (a *app) userHomeBase() string {
	if a.cfg.userHomeBase != "" {
		return a.cfg.userHomeBase
	}
	return "/home"
}

func (a *app) currentEUID() int {
	if a.testEUID != nil {
		return *a.testEUID
	}
	return os.Geteuid()
}

// writeUserPlan records exactly what applying would do, under data/users/.
// The plan is always written; the system user is only created with
// PEXORA_APPLY_USERS=1 running as root.
func (a *app) writeUserPlan(u *PanelUser) (string, error) {
	dir := filepath.Join(a.cfg.dataDir, "users")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	home := filepath.Join(a.userHomeBase(), u.Username)
	plan := fmt.Sprintf(`# PexoraPanel system-user plan for %s
# Generated %s — review before applying.
# Apply automatically by starting the panel with PEXORA_APPLY_USERS=1 as root,
# or run these commands manually as root:
#
#   useradd --create-home --home-dir %s --shell /usr/sbin/nologin --user-group %s
#   mkdir -p %s/public_html %s/logs %s/tmp
#   chown -R %s:%s %s
#   chmod 750 %s
#
# Panel record: email=%s diskLimitMb=%d bandwidthLimitMb=%d status=%s
# No hosting package — limits are set directly on the account.
`, u.Username, time.Now().UTC().Format(time.RFC3339),
		home, u.Username, home, home, home, u.Username, u.Username, home, home,
		u.Email, u.DiskLimitMB, u.BandwidthLimitMB, u.Status)
	path := filepath.Join(dir, u.Username+".plan.txt")
	if err := os.WriteFile(path, []byte(plan), 0o640); err != nil {
		return "", err
	}
	// Record-only home structure inside the panel data dir.
	recordHome := filepath.Join(dir, u.Username, "public_html")
	if err := os.MkdirAll(recordHome, 0o750); err != nil {
		return "", err
	}
	return path, nil
}

// applySystemUser creates the Linux user when explicitly enabled + root.
// Returns (created, honest message). No shell, validated username only,
// password is never involved (nologin account).
func (a *app) applySystemUser(u *PanelUser) (bool, string) {
	if !a.cfg.applyUsers {
		return false, "record only — system user plan written to data/users/" + u.Username +
			".plan.txt (start panel with PEXORA_APPLY_USERS=1 as root to create the Linux user)"
	}
	if a.currentEUID() != 0 {
		return false, "PEXORA_APPLY_USERS is on but the panel is not running as root — system user NOT created"
	}
	home := filepath.Join(a.userHomeBase(), u.Username)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "id", "-u", u.Username).Run(); err != nil {
		useradd, lookErr := exec.LookPath("useradd")
		if lookErr != nil {
			return false, "useradd not found on this system — system user NOT created"
		}
		out, runErr := exec.CommandContext(ctx, useradd,
			"--create-home", "--home-dir", home,
			"--shell", "/usr/sbin/nologin", "--user-group", u.Username).CombinedOutput()
		if runErr != nil {
			return false, "useradd failed: " + strings.TrimSpace(string(out))
		}
	}
	for _, sub := range []string{"public_html", "logs", "tmp"} {
		if err := os.MkdirAll(filepath.Join(home, sub), 0o750); err != nil {
			return false, "system user exists but home setup failed: " + err.Error()
		}
	}
	if chown, err := exec.LookPath("chown"); err == nil {
		exec.CommandContext(ctx, chown, "-R", u.Username+":"+u.Username, home).Run()
	}
	return true, "Linux system user " + u.Username + " created with home " + home
}

// --- HTTP handlers: admin user management ---

func (a *app) handleListUsers(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	data := a.store.snapshot()
	users := make([]map[string]any, 0, len(data.Users))
	for _, u := range data.Users {
		users = append(users, userView(a, u))
	}
	sort.Slice(users, func(i, j int) bool {
		return users[i]["username"].(string) < users[j]["username"].(string)
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "users": users, "applyUsers": a.cfg.applyUsers,
		"note": "No hosting packages — limits are set directly per user (0 = unlimited). " +
			"Bandwidth is counted from nginx access logs.",
	})
}

func (a *app) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	var body struct {
		Username         string `json:"username"`
		Email            string `json:"email"`
		Password         string `json:"password"`
		GeneratePasswd   bool   `json:"generatePassword"`
		DiskLimitMB      int64  `json:"diskLimitMb"`
		BandwidthLimitMB int64  `json:"bandwidthLimitMb"`
		Package          string `json:"package"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	username, err := validatePanelUsername(body.Username)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if username == a.admin.Username {
		writeError(w, http.StatusConflict, "that username is the panel admin")
		return
	}
	email := ""
	if strings.TrimSpace(body.Email) != "" {
		email, err = validateEmail(body.Email)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := validateLimits(body.DiskLimitMB, body.BandwidthLimitMB); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	password := body.Password
	generated := false
	if body.GeneratePasswd || password == "" {
		password, err = generatePassword()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		generated = true
	}
	if len(password) < 8 {
		writeError(w, http.StatusBadRequest, "password must be at least 8 characters")
		return
	}
	salt, hash, err := hashPassword(password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	id, err := randomToken(8)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	u := &PanelUser{
		ID: id, Username: username, Email: email, Package: body.Package,
		Salt: salt, Hash: hash, Iterations: pbkdf2Iterations,
		Role: "user", Status: "active",
		DiskLimitMB: body.DiskLimitMB, BandwidthLimitMB: body.BandwidthLimitMB,
		SystemStatus: "record only",
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	if body.Package != "" {
		pkg := a.packageByName(body.Package)
		if pkg == nil {
			writeError(w, http.StatusBadRequest, "package not found: "+body.Package)
			return
		}
		applyPackage(u, pkg)
	}
	err = a.store.mutate(func(d *storeData) error {
		for _, existing := range d.Users {
			if existing.Username == username {
				return fmt.Errorf("user %s already exists", username)
			}
		}
		d.Users = append(d.Users, u)
		return nil
	})
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	planPath, planErr := a.writeUserPlan(u)
	created, sysMsg := a.applySystemUser(u)
	if created {
		a.store.mutate(func(d *storeData) error {
			for _, rec := range d.Users {
				if rec.Username == username {
					rec.SystemStatus = "system user created"
				}
			}
			return nil
		})
		u.SystemStatus = "system user created"
		// Refresh PHP pools so they can run as this user.
		for _, s := range a.store.listWebsites() {
			if s.Owner == username {
				a.writePoolAndVhost(s)
			}
		}
	}
	resp := map[string]any{
		"ok": true, "user": userView(a, u),
		"systemUserCreated": created, "systemMessage": sysMsg,
		"planPath": planPath,
		"message":  "User " + username + " created",
	}
	if planErr != nil {
		resp["warning"] = "user created but plan file failed: " + planErr.Error()
	}
	if generated {
		resp["password"] = password // shown once, never stored plain
		resp["message"] = "User created — save the password now, it will not be shown again"
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (a *app) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	username := r.PathValue("username")
	var body struct {
		Status           *string `json:"status"`
		Email            *string `json:"email"`
		DiskLimitMB      *int64  `json:"diskLimitMb"`
		BandwidthLimitMB *int64  `json:"bandwidthLimitMb"`
		Password         string  `json:"password"`
		GeneratePasswd   bool    `json:"generatePassword"`
		Package          *string `json:"package"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	var shownPassword, newSalt, newHash string
	if body.Password != "" || body.GeneratePasswd {
		password := body.Password
		if body.GeneratePasswd || password == "" {
			var err error
			password, err = generatePassword()
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			shownPassword = password
		}
		if len(password) < 8 {
			writeError(w, http.StatusBadRequest, "password must be at least 8 characters")
			return
		}
		var err error
		newSalt, newHash, err = hashPassword(password)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	var updated *PanelUser
	statusChanged := false
	err := a.store.mutate(func(d *storeData) error {
		for _, u := range d.Users {
			if u.Username != username {
				continue
			}
			if body.Status != nil {
				if *body.Status != "active" && *body.Status != "suspended" {
					return errors.New("status must be active or suspended")
				}
				if u.Status != *body.Status {
					statusChanged = true
				}
				u.Status = *body.Status
			}
			if body.Email != nil {
				if strings.TrimSpace(*body.Email) == "" {
					u.Email = ""
				} else {
					email, err := validateEmail(*body.Email)
					if err != nil {
						return err
					}
					u.Email = email
				}
			}
			if body.DiskLimitMB != nil {
				u.DiskLimitMB = *body.DiskLimitMB
			}
			if body.BandwidthLimitMB != nil {
				u.BandwidthLimitMB = *body.BandwidthLimitMB
			}
			if body.Package != nil {
				if *body.Package == "" {
					u.Package = ""
				} else {
					found := false
					for _, pkg := range d.Packages {
						if pkg.Name == *body.Package {
							applyPackage(u, pkg)
							found = true
						}
					}
					if !found {
						return errors.New("package not found: " + *body.Package)
					}
				}
			}
			if err := validateLimits(u.DiskLimitMB, u.BandwidthLimitMB); err != nil {
				return err
			}
			if newHash != "" {
				u.Salt, u.Hash, u.Iterations = newSalt, newHash, pbkdf2Iterations
			}
			cp := *u
			updated = &cp
			return nil
		}
		return errors.New("user not found")
	})
	if err != nil {
		status := http.StatusBadRequest
		if err.Error() == "user not found" {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	a.writeUserPlan(updated)
	if updated.Status == "suspended" || newHash != "" {
		a.sessions.deleteUserSessions(username, "")
	}
	if statusChanged {
		// Suspended owner's vhosts serve the suspended page (and back).
		for _, s := range a.store.listWebsites() {
			if s.Owner == username {
				a.regenerateVhost(s)
			}
		}
	}
	resp := map[string]any{"ok": true, "user": userView(a, updated),
		"message": "User " + username + " updated"}
	if shownPassword != "" {
		resp["password"] = shownPassword
		resp["message"] = "Password reset — save it now, it will not be shown again"
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *app) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	username := r.PathValue("username")
	if a.store.getUser(username) == nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	// Resources are reassigned to the admin so nothing is silently
	// destroyed; cron jobs of the deleted user are removed (they would
	// run as a gone account) and their crontab file is regenerated empty.
	reassigned := 0
	err := a.store.mutate(func(d *storeData) error {
		for i, u := range d.Users {
			if u.Username == username {
				d.Users = append(d.Users[:i], d.Users[i+1:]...)
				break
			}
		}
		for _, s := range d.Websites {
			if s.Owner == username {
				s.Owner = a.admin.Username
				reassigned++
			}
		}
		for _, m := range d.Mailboxes {
			if m.Owner == username {
				m.Owner = a.admin.Username
				reassigned++
			}
		}
		for _, f := range d.Forwarders {
			if f.Owner == username {
				f.Owner = a.admin.Username
				reassigned++
			}
		}
		for _, rec := range d.Databases {
			if rec.Owner == username {
				rec.Owner = a.admin.Username
				reassigned++
			}
		}
		for _, rec := range d.DBUsers {
			if rec.Owner == username {
				rec.Owner = a.admin.Username
				reassigned++
			}
		}
		kept := d.CronJobs[:0]
		for _, j := range d.CronJobs {
			if j.Owner != username {
				kept = append(kept, j)
			}
		}
		d.CronJobs = kept
		return nil
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.sessions.deleteUserSessions(username, "")
	a.regenerateCrontab(username)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "deleted": username, "resourcesReassignedToAdmin": reassigned,
		"message": "User " + username + " deleted. Their websites/mail/databases now belong to the admin; " +
			"their cron jobs were removed. Any Linux system user was NOT removed — delete it manually if needed.",
	})
}

// --- My Account (any logged-in principal) ---

func (a *app) handleMyAccount(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	resp := map[string]any{
		"ok": true, "username": p.Username, "role": p.Role,
		"usage": a.usageFor(p.Username),
		"twoFactor": map[string]any{"enabled": a.getTOTP(p.Username).Enabled,
			"note": "TOTP two-factor with recovery codes."},
	}
	if u := a.store.getUser(p.Username); u != nil {
		resp["email"] = u.Email
		resp["status"] = u.Status
		resp["systemStatus"] = u.SystemStatus
		resp["createdAt"] = u.CreatedAt
		resp["diskLimitMb"] = u.DiskLimitMB
		resp["bandwidthLimitMb"] = u.BandwidthLimitMB
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *app) handleChangeMyPassword(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var body struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if len(body.NewPassword) < 8 {
		writeError(w, http.StatusBadRequest, "new password must be at least 8 characters")
		return
	}
	salt, hash, err := hashPassword(body.NewPassword)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if p.isAdmin() {
		if !verifyPassword(a.admin, body.CurrentPassword) {
			writeError(w, http.StatusUnauthorized, "current password is wrong")
			return
		}
		a.admin.Salt, a.admin.Hash, a.admin.Iterations = salt, hash, pbkdf2Iterations
		if err := saveAdmin(a.cfg.dataDir, a.admin); err != nil {
			writeError(w, http.StatusInternalServerError, "could not save admin password: "+err.Error())
			return
		}
	} else {
		u := a.store.getUser(p.Username)
		if u == nil || !verifyPanelPassword(u, body.CurrentPassword) {
			writeError(w, http.StatusUnauthorized, "current password is wrong")
			return
		}
		err := a.store.mutate(func(d *storeData) error {
			for _, rec := range d.Users {
				if rec.Username == p.Username {
					rec.Salt, rec.Hash, rec.Iterations = salt, hash, pbkdf2Iterations
					return nil
				}
			}
			return errors.New("user not found")
		})
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	// End other sessions of this account, keep the current one.
	keep := ""
	if cookie, err := r.Cookie(sessionCookieName(panelModeOf(r))); err == nil {
		keep = cookie.Value
	}
	a.sessions.deleteUserSessions(p.Username, keep)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true,
		"message": "Password changed. Other sessions were signed out."})
}
