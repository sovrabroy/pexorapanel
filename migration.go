package main

// cPanel migration (v1.0): upload a full backup / cpmove tar.gz, analyze
// first (nothing imported), then import on confirm into a panel user with
// a per-item report. Mailbox/FTP passwords cannot migrate (cPanel hashes
// are not portable here) — those accounts get fresh passwords and appear
// on a reset list, stated honestly in the report.

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func (a *app) migrationDir(id string) string {
	return filepath.Join(a.cfg.dataDir, "migrations", id)
}

// extractMigrationArchive streams a tar.gz into dest with traversal,
// symlink, absolute-path, entry-count, total-size and compression-ratio
// (zip-bomb) protections.
func extractMigrationArchive(srcPath, dest string, maxBytes int64) (int, int64, error) {
	f, err := os.Open(srcPath)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	compressed, _ := f.Stat()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return 0, 0, fmt.Errorf("not a valid .tar.gz archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	files := 0
	var total int64
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return files, total, err
		}
		if files > 300000 {
			return files, total, fmt.Errorf("archive has too many entries")
		}
		name := strings.TrimPrefix(header.Name, "./")
		if name == "" || strings.HasPrefix(name, "/") {
			continue
		}
		target, err := safeJoin(dest, name)
		if err != nil {
			return files, total, fmt.Errorf("unsafe path in archive: %s", header.Name)
		}
		switch header.Typeflag {
		case tar.TypeDir:
			os.MkdirAll(target, 0o755)
		case tar.TypeReg:
			total += header.Size
			if total > maxBytes {
				return files, total, fmt.Errorf("archive extracted size exceeds limit (%d MB)", maxBytes>>20)
			}
			if compressed != nil && compressed.Size() > 0 && total > 100*compressed.Size() && total > 100<<20 {
				return files, total, fmt.Errorf("archive compression ratio looks like a zip bomb — refused")
			}
			os.MkdirAll(filepath.Dir(target), 0o755)
			out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
			if err != nil {
				return files, total, err
			}
			_, copyErr := io.Copy(out, io.LimitReader(tr, maxBytes))
			closeErr := out.Close()
			if copyErr != nil {
				return files, total, copyErr
			}
			if closeErr != nil {
				return files, total, closeErr
			}
			files++
		default:
			continue // symlinks/devices skipped on purpose
		}
	}
	return files, total, nil
}

// findMigrationRoot locates the account root inside the extracted tree
// (handles backup-*/ , cpmove-user/ , user/ and flat layouts).
func findMigrationRoot(extracted string) string {
	candidates := []string{extracted}
	entries, _ := os.ReadDir(extracted)
	for _, e := range entries {
		if e.IsDir() {
			candidates = append(candidates, filepath.Join(extracted, e.Name()))
		}
	}
	best, bestScore := extracted, -1
	for _, c := range candidates {
		score := 0
		for _, marker := range []string{"homedir", "userdata", "dnszones", "mysql", "cron", "public_html", "mail"} {
			if _, err := os.Stat(filepath.Join(c, marker)); err == nil {
				score++
			}
		}
		if score > bestScore {
			best, bestScore = c, score
		}
	}
	return best
}

func parseKeyValueFile(path string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.Index(line, ":"); i > 0 {
			out[strings.TrimSpace(line[:i])] = strings.TrimSpace(line[i+1:])
		} else if i := strings.Index(line, "="); i > 0 {
			out[strings.TrimSpace(line[:i])] = strings.TrimSpace(line[i+1:])
		}
	}
	return out
}

func (a *app) analyzeMigration(root string) *MigrationReport {
	rep := &MigrationReport{Addon: []string{}, Subdomains: []string{}, DocRoots: []string{},
		Databases: []string{}, SQLDumps: []string{}, Mailboxes: []string{},
		DNSZones: []string{}, FTPAccounts: []string{}, SSLCerts: []string{},
		Conflicts: []string{}, Warnings: []string{}}
	rep.Files, rep.Bytes = dirFileCount(root)
	home := filepath.Join(root, "homedir")
	if _, err := os.Stat(home); err != nil {
		home = root
	}
	// userdata
	main := parseKeyValueFile(filepath.Join(root, "userdata", "main"))
	rep.CPUser = main["user"]
	rep.Primary = main["main_domain"]
	if rep.CPUser == "" {
		base := filepath.Base(root)
		rep.CPUser = strings.TrimPrefix(base, "cpmove-")
	}
	docRootByDomain := map[string]string{}
	if entries, err := os.ReadDir(filepath.Join(root, "userdata")); err == nil {
		for _, e := range entries {
			if e.IsDir() || e.Name() == "main" || strings.HasSuffix(e.Name(), ".cache") {
				continue
			}
			kv := parseKeyValueFile(filepath.Join(root, "userdata", e.Name()))
			dom := e.Name()
			if d, err := validateDomain(dom); err == nil {
				dom = d
				if kv["documentroot"] != "" {
					rel := kv["documentroot"]
					// /home/<user>/public_html[/sub] -> relative to homedir
					if i := strings.Index(rel, "/public_html"); i >= 0 {
						docRootByDomain[dom] = filepath.Join(home, rel[i+1:])
					} else {
						parts := strings.Split(strings.Trim(rel, "/"), "/")
						if len(parts) > 2 {
							docRootByDomain[dom] = filepath.Join(home, filepath.Join(parts[2:]...))
						}
					}
				}
				if dom != rep.Primary {
					if strings.Count(dom, ".") >= 2 && rep.Primary != "" && strings.HasSuffix(dom, "."+rep.Primary) {
						rep.Subdomains = append(rep.Subdomains, dom)
					} else {
						rep.Addon = append(rep.Addon, dom)
					}
				}
			}
		}
	}
	if rep.Primary == "" {
		// fall back to a dnszones entry
		if entries, err := os.ReadDir(filepath.Join(root, "dnszones")); err == nil {
			for _, e := range entries {
				name := strings.TrimSuffix(e.Name(), ".db")
				if d, err := validateDomain(name); err == nil {
					rep.Primary = d
					break
				}
			}
		}
	}
	if _, err := os.Stat(filepath.Join(home, "public_html")); err == nil {
		rep.DocRoots = append(rep.DocRoots, "public_html")
		if rep.Primary != "" {
			if _, ok := docRootByDomain[rep.Primary]; !ok {
				docRootByDomain[rep.Primary] = filepath.Join(home, "public_html")
			}
		}
	}
	for dom, dr := range docRootByDomain {
		if rel, err := filepath.Rel(home, dr); err == nil && rel != "public_html" {
			rep.DocRoots = append(rep.DocRoots, dom+" -> "+filepath.ToSlash(rel))
		}
	}
	// MySQL dumps
	filepath.Walk(filepath.Join(root, "mysql"), func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && strings.HasSuffix(strings.ToLower(info.Name()), ".sql") {
			rep.SQLDumps = append(rep.SQLDumps, filepath.ToSlash(strings.TrimPrefix(path, root+"/")))
			db := strings.TrimSuffix(info.Name(), ".sql")
			rep.Databases = append(rep.Databases, db)
		}
		return nil
	})
	// Mailboxes: mail/<domain>/<user> and etc/<domain>/passwd
	mailSeen := map[string]bool{}
	if doms, err := os.ReadDir(filepath.Join(home, "mail")); err == nil {
		for _, d := range doms {
			if !d.IsDir() {
				continue
			}
			users, _ := os.ReadDir(filepath.Join(home, "mail", d.Name()))
			for _, u := range users {
				if u.IsDir() && u.Name() != "cur" && u.Name() != "new" && u.Name() != "tmp" {
					addr := u.Name() + "@" + d.Name()
					if !mailSeen[addr] {
						mailSeen[addr] = true
						rep.Mailboxes = append(rep.Mailboxes, addr)
					}
				}
			}
		}
	}
	if doms, err := os.ReadDir(filepath.Join(home, "etc")); err == nil {
		for _, d := range doms {
			if !d.IsDir() {
				continue
			}
			if data, err := os.ReadFile(filepath.Join(home, "etc", d.Name(), "passwd")); err == nil {
				for _, line := range strings.Split(string(data), "\n") {
					user := strings.SplitN(line, ":", 2)[0]
					if user != "" {
						addr := user + "@" + d.Name()
						if !mailSeen[addr] {
							mailSeen[addr] = true
							rep.Mailboxes = append(rep.Mailboxes, addr)
						}
					}
				}
			}
		}
	}
	// Cron
	if entries, err := os.ReadDir(filepath.Join(root, "cron")); err == nil {
		for _, e := range entries {
			if data, err := os.ReadFile(filepath.Join(root, "cron", e.Name())); err == nil {
				for _, line := range strings.Split(string(data), "\n") {
					line = strings.TrimSpace(line)
					if line != "" && !strings.HasPrefix(line, "#") && !strings.Contains(line, "=") {
						rep.CronJobs++
					}
				}
			}
		}
	}
	// DNS zones
	if entries, err := os.ReadDir(filepath.Join(root, "dnszones")); err == nil {
		for _, e := range entries {
			rep.DNSZones = append(rep.DNSZones, strings.TrimSuffix(e.Name(), ".db"))
		}
	}
	// FTP accounts
	for _, rel := range []string{"proftpd/passwd", "ftp/passwd", "etc/proftpd/passwd"} {
		if data, err := os.ReadFile(filepath.Join(root, rel)); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				user := strings.SplitN(line, ":", 2)[0]
				if user != "" {
					rep.FTPAccounts = append(rep.FTPAccounts, user)
				}
			}
		}
	}
	// SSL certs presence
	for _, dir := range []string{"sslcerts", "apache_tls", "ssl"} {
		filepath.Walk(filepath.Join(root, dir), func(path string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() && (strings.HasSuffix(info.Name(), ".crt") || strings.HasSuffix(info.Name(), ".cert")) {
				rep.SSLCerts = append(rep.SSLCerts, info.Name())
			}
			return nil
		})
	}
	// Conflicts with existing panel data
	existing := map[string]bool{}
	for _, s := range a.store.listWebsites() {
		existing[s.Domain] = true
	}
	all := append([]string{}, rep.Addon...)
	all = append(all, rep.Subdomains...)
	if rep.Primary != "" {
		all = append(all, rep.Primary)
	}
	for _, dom := range all {
		if existing[dom] {
			rep.Conflicts = append(rep.Conflicts, "website "+dom+" already exists in PexoraPanel")
		}
	}
	if len(rep.Mailboxes) > 0 {
		rep.Warnings = append(rep.Warnings, "Mailbox passwords cannot migrate — imported mailboxes get fresh passwords and are listed for reset.")
	}
	if len(rep.SSLCerts) > 0 {
		rep.Warnings = append(rep.Warnings, "SSL certificates found in backup are listed only; issue fresh Let's Encrypt certs after DNS points here.")
	}
	sort.Strings(rep.Addon)
	sort.Strings(rep.Subdomains)
	sort.Strings(rep.Mailboxes)
	sort.Strings(rep.Databases)
	return rep
}

func (a *app) migrationFor(r *http.Request, id string) *MigrationJob {
	p := a.principal(r)
	for _, j := range a.store.snapshot().Migrations {
		if j.ID == id && a.owns(p, j.Owner) {
			return j
		}
	}
	return nil
}

func (a *app) saveMigration(j *MigrationJob) {
	_ = a.store.mutate(func(d *storeData) error {
		for i, e := range d.Migrations {
			if e.ID == j.ID {
				cp := *j
				d.Migrations[i] = &cp
				return nil
			}
		}
		d.Migrations = append(d.Migrations, j)
		return nil
	})
}

func (a *app) handleUploadMigration(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	maxMB := a.cfg.migrationMaxMB
	if maxMB <= 0 {
		maxMB = 2048
	}
	r.Body = http.MaxBytesReader(w, r.Body, (maxMB+10)<<20)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeError(w, 400, "upload too large or invalid (limit "+fmt.Sprint(maxMB)+" MB)")
		return
	}
	file, header, err := r.FormFile("archive")
	if err != nil {
		writeError(w, 400, "archive file field is required (.tar.gz cPanel backup)")
		return
	}
	defer file.Close()
	if !strings.HasSuffix(strings.ToLower(header.Filename), ".tar.gz") &&
		!strings.HasSuffix(strings.ToLower(header.Filename), ".tgz") {
		writeError(w, 400, "only .tar.gz / .tgz cPanel backups are accepted")
		return
	}
	id, _ := randomToken(8)
	dir := a.migrationDir(id)
	os.MkdirAll(filepath.Join(dir, "extracted"), 0o750)
	archivePath := filepath.Join(dir, "archive.tar.gz")
	out, err := os.OpenFile(archivePath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		writeError(w, 500, "could not store upload")
		return
	}
	written, err := io.Copy(out, io.LimitReader(file, maxMB<<20))
	out.Close()
	if err != nil || written == 0 {
		writeError(w, 400, "upload failed or empty")
		return
	}
	files, total, err := extractMigrationArchive(archivePath, filepath.Join(dir, "extracted"), maxMB<<20)
	if err != nil {
		os.RemoveAll(dir)
		writeError(w, 400, "extract failed: "+err.Error())
		return
	}
	root := findMigrationRoot(filepath.Join(dir, "extracted"))
	rep := a.analyzeMigration(root)
	job := &MigrationJob{ID: id, Owner: p.Username, FileName: filepath.Base(header.Filename),
		Status: "analyzed", CreatedAt: nowUTC(), Analysis: rep}
	a.saveMigration(job)
	a.audit(p.Username, p.Role, "migration.upload", header.Filename,
		fmt.Sprintf("%d files, %d bytes extracted", files, total), clientIP(r))
	writeJSON(w, 201, map[string]any{"ok": true, "job": job,
		"message": "Analyzed only — nothing imported yet. Review the report, choose the target user, then import."})
}

func (a *app) handleListMigrations(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var out []*MigrationJob
	for _, j := range a.store.snapshot().Migrations {
		if a.owns(p, j.Owner) {
			out = append(out, j)
		}
	}
	if out == nil {
		out = []*MigrationJob{}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "jobs": out})
}

func (a *app) handleDeleteMigration(w http.ResponseWriter, r *http.Request) {
	j := a.migrationFor(r, r.PathValue("id"))
	if j == nil {
		writeError(w, 404, "migration job not found")
		return
	}
	os.RemoveAll(a.migrationDir(j.ID))
	_ = a.store.mutate(func(d *storeData) error {
		kept := d.Migrations[:0]
		for _, e := range d.Migrations {
			if e.ID != j.ID {
				kept = append(kept, e)
			}
		}
		d.Migrations = kept
		return nil
	})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ensureWebsiteRecord creates (or returns) a website record + docroot +
// pool/vhost + default DNS zone. Returns site, created, error.
func (a *app) ensureWebsiteRecord(owner, domain, phpVersion string) (*Website, bool, error) {
	for _, s := range a.store.listWebsites() {
		if s.Domain == domain {
			return s, false, nil
		}
	}
	if phpVersion == "" {
		phpVersion = "8.3"
	}
	site, err := newWebsite(domain, phpVersion)
	if err != nil {
		return nil, false, err
	}
	site.Owner = owner
	if err := os.MkdirAll(a.store.docRoot(site), 0o755); err != nil {
		return nil, false, err
	}
	if err := a.store.addWebsite(site); err != nil {
		return nil, false, err
	}
	a.writePoolConfig(site)
	if fresh := a.store.getWebsite(site.ID); fresh != nil {
		site = fresh
	}
	a.regenerateVhost(site)
	a.ensureZone(site)
	return site, true, nil
}

func (a *app) handleImportMigration(w http.ResponseWriter, r *http.Request) {
	j := a.migrationFor(r, r.PathValue("id"))
	if j == nil {
		writeError(w, 404, "migration job not found")
		return
	}
	var body struct {
		TargetUser string `json:"targetUser"`
		Conflict   string `json:"conflict"` // skip | rename
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	p := a.principal(r)
	target, err := a.resolveOwner(p, body.TargetUser)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if body.Conflict == "" {
		body.Conflict = "skip"
	}
	if body.Conflict != "skip" && body.Conflict != "rename" {
		writeError(w, 400, "conflict must be skip or rename")
		return
	}
	root := findMigrationRoot(filepath.Join(a.migrationDir(j.ID), "extracted"))
	rep := a.analyzeMigration(root)
	home := filepath.Join(root, "homedir")
	if _, err := os.Stat(home); err != nil {
		home = root
	}
	var results []*MigrationItem
	var reset []string
	add := func(kind, name, status, detail string) {
		results = append(results, &MigrationItem{Kind: kind, Name: name, Status: status, Detail: detail})
	}
	// Websites
	domains := []string{}
	if rep.Primary != "" {
		domains = append(domains, rep.Primary)
	}
	domains = append(domains, rep.Addon...)
	domains = append(domains, rep.Subdomains...)
	// docroot mapping from userdata again
	docRoots := map[string]string{}
	if rep.Primary != "" {
		docRoots[rep.Primary] = filepath.Join(home, "public_html")
	}
	if entries, err := os.ReadDir(filepath.Join(root, "userdata")); err == nil {
		for _, e := range entries {
			kv := parseKeyValueFile(filepath.Join(root, "userdata", e.Name()))
			if kv["documentroot"] == "" {
				continue
			}
			rel := kv["documentroot"]
			if i := strings.Index(rel, "/public_html"); i >= 0 {
				docRoots[e.Name()] = filepath.Join(home, rel[i+1:])
			} else {
				parts := strings.Split(strings.Trim(rel, "/"), "/")
				if len(parts) > 2 {
					docRoots[e.Name()] = filepath.Join(home, filepath.Join(parts[2:]...))
				}
			}
		}
	}
	for _, dom := range domains {
		d, err := validateDomain(dom)
		if err != nil {
			add("website", dom, "failed", err.Error())
			continue
		}
		exists := false
		for _, s := range a.store.listWebsites() {
			if s.Domain == d {
				exists = true
			}
		}
		importDomain := d
		if exists {
			if body.Conflict == "skip" {
				add("website", d, "skipped", "already exists (conflict=skip)")
				continue
			}
			importDomain = "migrated." + d
		}
		site, created, err := a.ensureWebsiteRecord(target, importDomain, "8.3")
		if err != nil {
			add("website", d, "failed", err.Error())
			continue
		}
		src := docRoots[d]
		if src == "" {
			src = filepath.Join(home, "public_html")
		}
		n := 0
		if _, err := os.Stat(src); err == nil {
			// remove placeholder index so migrated site wins
			os.Remove(filepath.Join(a.store.docRoot(site), "index.html"))
			n, err = copyTree(src, a.store.docRoot(site))
			if err != nil {
				add("website", importDomain, "failed", "file copy: "+err.Error())
				continue
			}
		}
		status := "ok"
		if !created {
			status = "skipped"
		}
		add("website", importDomain, status, fmt.Sprintf("%d files copied", n))
		// DNS zone import if present
		zonePath := filepath.Join(root, "dnszones", d+".db")
		if data, err := os.ReadFile(zonePath); err == nil {
			if z := a.zoneForDomain(importDomain); z != nil {
				recs, errs := parseZoneFile(importDomain, string(data))
				added := 0
				for _, rec := range recs {
					if checkDNSConflicts(z.Records, rec, "") == nil {
						z.Records = append(z.Records, rec)
						added++
					}
				}
				a.saveZone(z)
				add("dns", importDomain, "ok", fmt.Sprintf("%d records imported, %d line errors", added, len(errs)))
			}
		}
	}
	// Databases
	c := a.mysql()
	mysqlOK, mysqlNote := c.status(r.Context())
	for _, dump := range rep.SQLDumps {
		dbName := strings.TrimSuffix(filepath.Base(dump), ".sql")
		if !mysqlOK {
			add("database", dbName, "failed", "MySQL unavailable: "+mysqlNote+" (dump kept in migration folder)")
			continue
		}
		name, err := validateMySQLIdent("database", dbName)
		if err != nil {
			add("database", dbName, "failed", err.Error())
			continue
		}
		if err := c.execSQL(r.Context(), sqlCreateDatabase(name)); err != nil {
			add("database", name, "failed", err.Error())
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(dump)))
		if err != nil {
			add("database", name, "failed", err.Error())
			continue
		}
		// Strip CREATE DATABASE / USE so dump lands in the created DB.
		var kept []string
		for _, line := range strings.Split(string(data), "\n") {
			up := strings.ToUpper(strings.TrimSpace(line))
			if strings.HasPrefix(up, "CREATE DATABASE") || strings.HasPrefix(up, "USE ") {
				continue
			}
			kept = append(kept, line)
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
		_, err = c.run(ctx, "USE "+quoteIdent(name)+";\n"+strings.Join(kept, "\n"))
		cancel()
		if err != nil {
			add("database", name, "failed", "dump import: "+err.Error())
			continue
		}
		a.recordDatabase(name, target)
		add("database", name, "ok", "created + dump imported")
	}
	// Mailboxes
	for _, addr := range rep.Mailboxes {
		parts := strings.SplitN(addr, "@", 2)
		if len(parts) != 2 {
			continue
		}
		exists := false
		for _, mb := range a.store.snapshot().Mailboxes {
			if mb.Address == addr {
				exists = true
			}
		}
		if exists {
			add("mailbox", addr, "skipped", "already exists")
			continue
		}
		pw, _ := generatePassword()
		hash, scheme, err := hashMailboxPassword(r.Context(), pw)
		if err != nil {
			add("mailbox", addr, "failed", err.Error())
			continue
		}
		id, _ := randomToken(8)
		mb := &Mailbox{ID: id, Owner: target, Address: addr, Domain: parts[1],
			PasswordHash: hash, HashScheme: scheme, QuotaMB: 1024, Status: "active", CreatedAt: nowUTC()}
		_ = a.store.mutate(func(d *storeData) error {
			d.Mailboxes = append(d.Mailboxes, mb)
			return nil
		})
		dest := a.mailboxDir(addr)
		createMaildir(dest)
		srcMail := filepath.Join(home, "mail", parts[1], parts[0])
		if _, err := os.Stat(srcMail); err == nil {
			copyTree(srcMail, filepath.Join(dest, "Maildir"))
		}
		reset = append(reset, addr+" (new password set by admin — cPanel password could not migrate)")
		add("mailbox", addr, "ok", "created with fresh password; mail copied if present")
	}
	if len(rep.Mailboxes) > 0 {
		a.regenerateMailConfig()
	}
	// Cron
	if entries, err := os.ReadDir(filepath.Join(root, "cron")); err == nil {
		for _, e := range entries {
			data, err := os.ReadFile(filepath.Join(root, "cron", e.Name()))
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") || strings.Contains(line, "=") {
					continue
				}
				fields := strings.Fields(line)
				if len(fields) < 6 {
					add("cron", truncStr(line, 60), "failed", "cannot parse cron line")
					continue
				}
				schedule := strings.Join(fields[:5], " ")
				command := strings.Join(fields[5:], " ")
				if _, err := validateCronJob("migrated", schedule, command, ""); err != nil {
					add("cron", truncStr(line, 60), "failed", err.Error())
					continue
				}
				dup := false
				for _, cj := range a.store.snapshot().CronJobs {
					if cj.Owner == target && cj.Schedule == schedule && cj.Command == command {
						dup = true
					}
				}
				if dup {
					add("cron", schedule, "skipped", "already exists")
					continue
				}
				id, _ := randomToken(8)
				job := &CronJob{ID: id, Owner: target, Label: "Migrated from cPanel",
					Schedule: schedule, Command: command, Enabled: true, CreatedAt: nowUTC()}
				_ = a.store.mutate(func(d *storeData) error {
					d.CronJobs = append(d.CronJobs, job)
					return nil
				})
				add("cron", schedule+" "+truncStr(command, 40), "ok", "")
			}
		}
		a.regenerateCrontab(target)
	}
	// FTP accounts (fresh passwords, reset list)
	for _, user := range rep.FTPAccounts {
		pw, _ := generatePassword()
		hash, err := hashFTPPPassword(pw)
		if err != nil {
			add("ftp", user, "failed", err.Error())
			continue
		}
		dom := rep.Primary
		exists := false
		for _, f := range a.store.snapshot().FTPAccounts {
			if f.Username == user && f.Owner == target {
				exists = true
			}
		}
		if exists {
			add("ftp", user, "skipped", "already exists")
			continue
		}
		id, _ := randomToken(8)
		acc := &FTPAccount{ID: id, Owner: target, Username: user, Domain: dom,
			HomeDir: "/", PasswordHash: hash, Status: "active", CreatedAt: nowUTC()}
		_ = a.store.mutate(func(d *storeData) error {
			d.FTPAccounts = append(d.FTPAccounts, acc)
			return nil
		})
		reset = append(reset, "FTP "+user+" (new password set by admin)")
		add("ftp", user, "ok", "created with fresh password")
	}
	if len(rep.FTPAccounts) > 0 {
		a.regenerateFTPConfig()
	}
	for _, cert := range rep.SSLCerts {
		add("ssl", cert, "skipped", "listed only — issue fresh Let's Encrypt after DNS moves")
	}
	j.Status = "imported"
	j.TargetUser = target
	j.Analysis = rep
	j.Results = results
	j.ResetList = reset
	a.saveMigration(j)
	a.audit(p.Username, p.Role, "migration.import", j.FileName,
		fmt.Sprintf("into %s, %d items", target, len(results)), clientIP(r))
	a.notify(target, "migration", "cPanel migration imported",
		fmt.Sprintf("%d items processed. Check the migration report; mailbox/FTP passwords need reset.", len(results)))
	writeJSON(w, 200, map[string]any{"ok": true, "job": j})
}

func (a *app) zoneForDomain(domain string) *DNSZone {
	for _, z := range a.store.snapshot().DNSZones {
		if z.Domain == domain {
			return z
		}
	}
	return nil
}
