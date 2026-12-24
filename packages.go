package main

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Hosting Packages (v1.3, WHM-style): admin creates packages with limits,
// assigns one per user account. Disk/bandwidth limits copy onto the user
// record; website/database/email/FTP counts are enforced at creation.
// 0 = unlimited for every limit.

type Package struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	DiskLimitMB      int64  `json:"diskLimitMb"`
	BandwidthLimitMB int64  `json:"bandwidthLimitMb"`
	MaxWebsites      int    `json:"maxWebsites"`
	MaxDatabases     int    `json:"maxDatabases"`
	MaxEmail         int    `json:"maxEmail"`
	MaxFTP           int    `json:"maxFtp"`
	CreatedAt        string `json:"createdAt"`
}

var packageNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _-]{0,39}$`)

func (p *Package) validate() error {
	p.Name = strings.TrimSpace(p.Name)
	if !packageNameRe.MatchString(p.Name) {
		return fmt.Errorf("package name must be 1-40 letters, numbers, spaces, - or _")
	}
	if err := validateLimits(p.DiskLimitMB, p.BandwidthLimitMB); err != nil {
		return err
	}
	for _, n := range []int{p.MaxWebsites, p.MaxDatabases, p.MaxEmail, p.MaxFTP} {
		if n < 0 || n > 100000 {
			return fmt.Errorf("package counts must be 0 (unlimited) to 100000")
		}
	}
	return nil
}

func (a *app) packageByName(name string) *Package {
	for _, p := range a.store.snapshot().Packages {
		if strings.EqualFold(p.Name, name) {
			return p
		}
	}
	return nil
}

// applyPackage copies package limits onto a user record.
func applyPackage(u *PanelUser, p *Package) {
	u.Package = p.Name
	u.DiskLimitMB = p.DiskLimitMB
	u.BandwidthLimitMB = p.BandwidthLimitMB
}

// checkCountLimit enforces package count limits for a user owner.
// kind: websites | databases | email | ftp. Admin owner is unlimited.
func (a *app) checkCountLimit(owner, kind string) error {
	if owner == "" || owner == a.admin.Username {
		return nil
	}
	rec := a.store.getUser(owner)
	if rec == nil || rec.Package == "" {
		return nil
	}
	p := a.packageByName(rec.Package)
	if p == nil {
		return nil
	}
	d := a.store.snapshot()
	count, limit := 0, 0
	switch kind {
	case "websites":
		limit = p.MaxWebsites
		for _, s := range d.Websites {
			if s.Owner == owner && !s.IsStaging {
				count++
			}
		}
	case "databases":
		limit = p.MaxDatabases
		for _, db := range d.Databases {
			if db.Owner == owner {
				count++
			}
		}
	case "email":
		limit = p.MaxEmail
		for _, m := range d.Mailboxes {
			if m.Owner == owner {
				count++
			}
		}
	case "ftp":
		limit = p.MaxFTP
		for _, f := range d.FTPAccounts {
			if f.Owner == owner {
				count++
			}
		}
	}
	if limit > 0 && count >= limit {
		return fmt.Errorf("package %q limit reached: %d %s allowed — upgrade the package or remove one", p.Name, limit, kind)
	}
	return nil
}

func (a *app) handleListPackages(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	d := a.store.snapshot()
	counts := map[string]int{}
	for _, u := range d.Users {
		if u.Package != "" {
			counts[u.Package]++
		}
	}
	type pkgView struct {
		*Package
		Users int `json:"users"`
	}
	out := []pkgView{}
	for _, p := range d.Packages {
		out = append(out, pkgView{p, counts[p.Name]})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "packages": out})
}

func (a *app) handleCreatePackage(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	var p Package
	if !decodeJSON(w, r, &p) {
		return
	}
	if err := p.validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	id, err := randomToken(8)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	p.ID = id
	p.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	err = a.store.mutate(func(d *storeData) error {
		for _, e := range d.Packages {
			if strings.EqualFold(e.Name, p.Name) {
				return fmt.Errorf("package %q already exists", p.Name)
			}
		}
		d.Packages = append(d.Packages, &p)
		return nil
	})
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "package": p})
}

func (a *app) handleUpdatePackage(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	id := r.PathValue("id")
	var p Package
	if !decodeJSON(w, r, &p) {
		return
	}
	if err := p.validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	err := a.store.mutate(func(d *storeData) error {
		for _, e := range d.Packages {
			if e.ID != id && strings.EqualFold(e.Name, p.Name) {
				return fmt.Errorf("package %q already exists", p.Name)
			}
		}
		for _, e := range d.Packages {
			if e.ID == id {
				oldName := e.Name
				e.Name, e.DiskLimitMB, e.BandwidthLimitMB = p.Name, p.DiskLimitMB, p.BandwidthLimitMB
				e.MaxWebsites, e.MaxDatabases, e.MaxEmail, e.MaxFTP =
					p.MaxWebsites, p.MaxDatabases, p.MaxEmail, p.MaxFTP
				// Re-apply to every user on this package.
				for _, u := range d.Users {
					if u.Package == oldName {
						applyPackage(u, e)
					}
				}
				return nil
			}
		}
		return fmt.Errorf("package not found")
	})
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *app) handleDeletePackage(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAdmin(w, r); !ok {
		return
	}
	id := r.PathValue("id")
	err := a.store.mutate(func(d *storeData) error {
		for i, e := range d.Packages {
			if e.ID == id {
				for _, u := range d.Users {
					if u.Package == e.Name {
						return fmt.Errorf("package %q is assigned to user %s — change their package first", e.Name, u.Username)
					}
				}
				d.Packages = append(d.Packages[:i], d.Packages[i+1:]...)
				return nil
			}
		}
		return fmt.Errorf("package not found")
	})
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
