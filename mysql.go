package main

// MySQL/MariaDB management through the mariadb/mysql CLI (stdlib only,
// no driver). SQL is fed on stdin, never argv; the admin password goes
// in a temp --defaults-extra-file (mode 0600), never argv/logs/responses.
// Identifiers are allowlist-validated and backtick-quoted; string
// literals are escaped. No shell anywhere.

import (
	"bytes"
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

// Identifier rules: database/user names the panel will create or touch.
// Deliberately stricter than MySQL itself — no quotes, spaces or dashes.
var mysqlIdentRe = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)

func validateMySQLIdent(kind, raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if !mysqlIdentRe.MatchString(name) {
		return "", fmt.Errorf("%s name must be 1-64 characters of letters, digits and underscore only", kind)
	}
	lower := strings.ToLower(name)
	switch lower {
	case "mysql", "information_schema", "performance_schema", "sys", "root":
		return "", fmt.Errorf("%s name %q is reserved", kind, name)
	}
	return name, nil
}

// quoteIdent backtick-quotes an already-validated identifier.
func quoteIdent(name string) string {
	return "`" + strings.ReplaceAll(name, "`", "``") + "`"
}

// quoteLiteral renders a MySQL string literal with escaping. Backslashes
// are escaped first so a trailing backslash cannot escape the quote.
func quoteLiteral(s string) string {
	r := strings.NewReplacer(
		`\`, `\\`,
		`'`, `\'`,
		`"`, `\"`,
		"\x00", `\0`,
		"\n", `\n`,
		"\r", `\r`,
		"\x1a", `\Z`,
	)
	return "'" + r.Replace(s) + "'"
}

// --- SQL statement builders (pure functions, unit-tested) ---

func sqlCreateDatabase(name string) string {
	return "CREATE DATABASE IF NOT EXISTS " + quoteIdent(name) +
		" CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
}

func sqlDropDatabase(name string) string {
	return "DROP DATABASE IF EXISTS " + quoteIdent(name) + ";"
}

func sqlCreateUser(user, host, password string) string {
	return fmt.Sprintf("CREATE USER IF NOT EXISTS %s@%s IDENTIFIED BY %s;",
		quoteLiteral(user), quoteLiteral(host), quoteLiteral(password))
}

func sqlAlterUserPassword(user, host, password string) string {
	return fmt.Sprintf("ALTER USER %s@%s IDENTIFIED BY %s;",
		quoteLiteral(user), quoteLiteral(host), quoteLiteral(password))
}

func sqlDropUser(user, host string) string {
	return fmt.Sprintf("DROP USER IF EXISTS %s@%s;", quoteLiteral(user), quoteLiteral(host))
}

func sqlGrant(user, host, db string) string {
	return fmt.Sprintf("GRANT ALL PRIVILEGES ON %s.* TO %s@%s;",
		quoteIdent(db), quoteLiteral(user), quoteLiteral(host))
}

func sqlRevoke(user, host, db string) string {
	return fmt.Sprintf("REVOKE ALL PRIVILEGES ON %s.* FROM %s@%s;",
		quoteIdent(db), quoteLiteral(user), quoteLiteral(host))
}

const sqlListDatabases = "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA " +
	"WHERE SCHEMA_NAME NOT IN ('information_schema','performance_schema','mysql','sys') ORDER BY SCHEMA_NAME;"

const sqlListUsers = "SELECT User, Host FROM mysql.user " +
	"WHERE User NOT IN ('root','mysql.sys','mysql.session','mysql.infoschema','mariadb.sys') ORDER BY User, Host;"

const sqlListGrants = "SELECT GRANTEE, TABLE_SCHEMA FROM information_schema.SCHEMA_PRIVILEGES " +
	"WHERE TABLE_SCHEMA NOT IN ('information_schema','performance_schema','mysql','sys');"

// --- CLI client ---

type mysqlClient struct {
	bin       string // mariadb or mysql, "" if not found
	adminUser string
	adminPass string
	host      string
	port      string
	socket    string
}

func (a *app) mysql() mysqlClient {
	bin := a.cfg.mysqlBin
	if bin == "" {
		for _, candidate := range []string{"mariadb", "mysql"} {
			if path, err := exec.LookPath(candidate); err == nil {
				bin = path
				break
			}
		}
	} else if path, err := exec.LookPath(bin); err == nil {
		bin = path
	} else {
		bin = ""
	}
	return mysqlClient{
		bin: bin, adminUser: a.cfg.mysqlAdminUser, adminPass: a.cfg.mysqlAdminPassword,
		host: a.cfg.mysqlHost, port: a.cfg.mysqlPort, socket: a.cfg.mysqlSocket,
	}
}

// run executes SQL via stdin and returns tab-separated rows.
// The admin password is written to a 0600 temp defaults file, deleted after.
func (c mysqlClient) run(ctx context.Context, sql string) ([][]string, error) {
	if c.bin == "" {
		return nil, errors.New("MariaDB/MySQL client (mariadb/mysql) is not installed on this server — install MariaDB (the PexoraPanel installer does) and try again")
	}
	args := []string{"--batch", "--skip-column-names", "--raw"}
	if c.adminPass != "" {
		f, err := os.CreateTemp("", "pexora-my-*.cnf")
		if err != nil {
			return nil, err
		}
		tmpName := f.Name()
		defer os.Remove(tmpName)
		if err := f.Chmod(0o600); err != nil {
			f.Close()
			return nil, err
		}
		// Escape for cnf: quote the password.
		esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(c.adminPass)
		fmt.Fprintf(f, "[client]\npassword=\"%s\"\n", esc)
		f.Close()
		args = append([]string{"--defaults-extra-file=" + tmpName}, args...)
	}
	if c.socket != "" {
		args = append(args, "--socket="+c.socket)
	} else if c.host != "" {
		args = append(args, "--host="+c.host)
		if c.port != "" {
			args = append(args, "--port="+c.port)
		}
	}
	if c.adminUser != "" {
		args = append(args, "--user="+c.adminUser)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.bin, args...)
	cmd.Stdin = strings.NewReader(sql)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		if len(msg) > 500 {
			msg = msg[:500]
		}
		return nil, fmt.Errorf("MySQL error: %s", msg)
	}
	rows := [][]string{}
	for _, line := range strings.Split(strings.TrimRight(stdout.String(), "\n"), "\n") {
		if line == "" {
			continue
		}
		rows = append(rows, strings.Split(line, "\t"))
	}
	return rows, nil
}

func (c mysqlClient) execSQL(ctx context.Context, statements ...string) error {
	_, err := c.run(ctx, strings.Join(statements, "\n"))
	return err
}

// status probes the server honestly.
func (c mysqlClient) status(ctx context.Context) (bool, string) {
	if c.bin == "" {
		return false, "MariaDB/MySQL client not installed on this server"
	}
	rows, err := c.run(ctx, "SELECT VERSION();")
	if err != nil {
		return false, err.Error()
	}
	version := ""
	if len(rows) > 0 && len(rows[0]) > 0 {
		version = rows[0][0]
	}
	return true, version
}

func (a *app) phpMyAdminInfo(r *http.Request) map[string]any {
	if a.cfg.phpMyAdminURL != "" {
		return map[string]any{"installed": true, "url": a.cfg.phpMyAdminURL,
			"note": "configured via PEXORA_PHPMYADMIN_URL"}
	}
	for _, dir := range []string{"/usr/share/phpmyadmin", "/usr/share/phpMyAdmin"} {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return map[string]any{"installed": true, "url": toolsURL(r, "/phpmyadmin"),
				"note": "phpMyAdmin (sign in with a database user)"}
		}
	}
	return map[string]any{"installed": false, "url": "",
		"note": "phpMyAdmin is not installed — re-run the one-click installer to add it automatically"}
}

// --- Ownership records (v0.3) ---

func (a *app) dbOwner(name string) (string, bool) {
	for _, rec := range a.store.snapshot().Databases {
		if rec.Name == name {
			return rec.Owner, true
		}
	}
	return a.admin.Username, false // pre-v0.3 / unmanaged = admin
}

func (a *app) dbUserOwner(name string) (string, bool) {
	for _, rec := range a.store.snapshot().DBUsers {
		if rec.Name == name {
			return rec.Owner, true
		}
	}
	return a.admin.Username, false
}

func (a *app) recordDatabase(name, owner string) {
	a.store.mutate(func(d *storeData) error {
		for _, rec := range d.Databases {
			if rec.Name == name {
				rec.Owner = owner
				return nil
			}
		}
		d.Databases = append(d.Databases, &DBRecord{Name: name, Owner: owner,
			CreatedAt: time.Now().UTC().Format(time.RFC3339)})
		return nil
	})
}

func (a *app) recordDBUser(name, owner string) {
	a.store.mutate(func(d *storeData) error {
		for _, rec := range d.DBUsers {
			if rec.Name == name {
				rec.Owner = owner
				return nil
			}
		}
		d.DBUsers = append(d.DBUsers, &DBUserRecord{Name: name, Owner: owner,
			CreatedAt: time.Now().UTC().Format(time.RFC3339)})
		return nil
	})
}

func (a *app) forgetDatabase(name string) {
	a.store.mutate(func(d *storeData) error {
		kept := d.Databases[:0]
		for _, rec := range d.Databases {
			if rec.Name != name {
				kept = append(kept, rec)
			}
		}
		d.Databases = kept
		return nil
	})
}

func (a *app) forgetDBUser(name string) {
	a.store.mutate(func(d *storeData) error {
		kept := d.DBUsers[:0]
		for _, rec := range d.DBUsers {
			if rec.Name != name {
				kept = append(kept, rec)
			}
		}
		d.DBUsers = kept
		return nil
	})
}

// prefixedIdent enforces cPanel-style <username>_ prefix for panel users
// so accounts cannot squat or collide with each other's names. Admin
// names are untouched (back-compat).
func (a *app) prefixedIdent(owner, name string) string {
	if owner == "" || owner == a.admin.Username {
		return name
	}
	prefix := strings.ReplaceAll(owner, "-", "_") + "_"
	if strings.HasPrefix(name, prefix) {
		return name
	}
	return prefix + name
}

// --- HTTP handlers ---

func (a *app) handleDatabasesStatus(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	ownerFilter := ""
	if p.isAdmin() {
		ownerFilter = r.URL.Query().Get("owner")
	}
	c := a.mysql()
	ok, detail := c.status(r.Context())
	resp := map[string]any{
		"ok": true, "available": ok, "detail": detail,
		"host": emptyOr(c.host, "localhost"), "port": emptyOr(c.port, "3306"),
		"socket": c.socket, "adminUser": c.adminUser,
		"phpmyadmin": a.phpMyAdminInfo(r),
		"databases":  []any{}, "users": []any{}, "grants": []any{},
	}
	if !ok {
		writeJSON(w, http.StatusOK, resp)
		return
	}
	dbRows, err := c.run(r.Context(), sqlListDatabases)
	if err != nil {
		resp["available"] = false
		resp["detail"] = err.Error()
		writeJSON(w, http.StatusOK, resp)
		return
	}
	// Databases/users are objects with owners; a panel user only ever
	// sees their own records, the admin sees all (+ unmanaged pre-v0.3).
	dbs := []map[string]any{}
	visibleDB := map[string]bool{}
	for _, row := range dbRows {
		if len(row) == 0 {
			continue
		}
		owner, managed := a.dbOwner(row[0])
		if !a.owns(p, owner) || (ownerFilter != "" && owner != ownerFilter) {
			continue
		}
		visibleDB[row[0]] = true
		dbs = append(dbs, map[string]any{"name": row[0], "owner": owner, "managed": managed})
	}
	sort.Slice(dbs, func(i, j int) bool { return dbs[i]["name"].(string) < dbs[j]["name"].(string) })
	users := []map[string]any{}
	if userRows, err := c.run(r.Context(), sqlListUsers); err == nil {
		for _, row := range userRows {
			if len(row) < 2 {
				continue
			}
			owner, managed := a.dbUserOwner(row[0])
			if !a.owns(p, owner) || (ownerFilter != "" && owner != ownerFilter) {
				continue
			}
			users = append(users, map[string]any{"user": row[0], "host": row[1],
				"owner": owner, "managed": managed})
		}
	}
	grants := []map[string]any{}
	if grantRows, err := c.run(r.Context(), sqlListGrants); err == nil {
		for _, row := range grantRows {
			if len(row) >= 2 && visibleDB[row[1]] {
				grants = append(grants, map[string]any{"grantee": row[0], "database": row[1]})
			}
		}
	}
	resp["databases"] = dbs
	resp["users"] = users
	resp["grants"] = grants
	writeJSON(w, http.StatusOK, resp)
}

func (a *app) handleCreateDatabase(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var body struct {
		Name           string `json:"name"`
		CreateUser     bool   `json:"createUser"`
		Username       string `json:"username"`
		Password       string `json:"password"`
		GeneratePasswd bool   `json:"generatePassword"`
		Owner          string `json:"owner"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	owner, err := a.resolveOwner(p, body.Owner)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := a.checkCountLimit(owner, "databases"); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	name, err := validateMySQLIdent("database", body.Name)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	name = a.prefixedIdent(owner, name)
	if _, err := validateMySQLIdent("database", name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error()+" (including your "+owner+"_ prefix)")
		return
	}
	if existingOwner, managed := a.dbOwner(name); managed && existingOwner != owner {
		writeError(w, http.StatusConflict, "database "+name+" already exists")
		return
	}
	c := a.mysql()
	if err := c.execSQL(r.Context(), sqlCreateDatabase(name)); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	a.recordDatabase(name, owner)
	resp := map[string]any{"ok": true, "database": name,
		"host": emptyOr(c.host, "localhost"), "port": emptyOr(c.port, "3306"),
		"message": "Database " + name + " created"}
	if body.CreateUser {
		username := body.Username
		if username == "" {
			username = name
		}
		username = a.prefixedIdent(owner, username)
		user, password, err := a.createDBUser(r.Context(), c, username, body.Password, body.GeneratePasswd)
		if err == nil {
			a.recordDBUser(user, owner)
		}
		if err != nil {
			resp["ok"] = true
			resp["warning"] = "Database created, but user creation failed: " + err.Error()
			writeJSON(w, http.StatusCreated, resp)
			return
		}
		if err := c.execSQL(r.Context(), sqlGrant(user, "localhost", name), "FLUSH PRIVILEGES;"); err != nil {
			resp["warning"] = "Database and user created, but grant failed: " + err.Error()
			resp["username"] = user
			resp["password"] = password
			writeJSON(w, http.StatusCreated, resp)
			return
		}
		resp["username"] = user
		resp["password"] = password // shown once, never stored by the panel
		resp["message"] = "Database and user created — save the password now, it will not be shown again"
	}
	writeJSON(w, http.StatusCreated, resp)
}

// createDBUser validates and creates a user; returns the password used
// (generated if requested/empty) for one-time display.
func (a *app) createDBUser(ctx context.Context, c mysqlClient, rawUser, password string, generate bool) (string, string, error) {
	user, err := validateMySQLIdent("user", rawUser)
	if err != nil {
		return "", "", err
	}
	if generate || password == "" {
		password, err = generatePassword()
		if err != nil {
			return "", "", err
		}
	}
	if len(password) < 8 {
		return "", "", errors.New("database user password must be at least 8 characters")
	}
	if err := c.execSQL(ctx, sqlCreateUser(user, "localhost", password)); err != nil {
		return "", "", err
	}
	return user, password, nil
}

func (a *app) handleDeleteDatabase(w http.ResponseWriter, r *http.Request) {
	name, err := validateMySQLIdent("database", r.PathValue("name"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if owner, _ := a.dbOwner(name); !a.owns(a.principal(r), owner) {
		writeError(w, http.StatusNotFound, "database not found")
		return
	}
	if err := a.mysql().execSQL(r.Context(), sqlDropDatabase(name)); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	a.forgetDatabase(name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Database " + name + " deleted"})
}

func (a *app) handleCreateDBUser(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var body struct {
		Username       string `json:"username"`
		Password       string `json:"password"`
		GeneratePasswd bool   `json:"generatePassword"`
		Database       string `json:"database"` // optional: grant immediately
		Owner          string `json:"owner"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	owner, err := a.resolveOwner(p, body.Owner)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rawUser, err := validateMySQLIdent("user", body.Username)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rawUser = a.prefixedIdent(owner, rawUser)
	if _, err := validateMySQLIdent("user", rawUser); err != nil {
		writeError(w, http.StatusBadRequest, err.Error()+" (including your "+owner+"_ prefix)")
		return
	}
	if existingOwner, managed := a.dbUserOwner(rawUser); managed && existingOwner != owner {
		writeError(w, http.StatusConflict, "database user "+rawUser+" already exists")
		return
	}
	c := a.mysql()
	user, password, err := a.createDBUser(r.Context(), c, rawUser, body.Password, body.GeneratePasswd)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	a.recordDBUser(user, owner)
	resp := map[string]any{"ok": true, "username": user, "password": password,
		"host": emptyOr(c.host, "localhost"), "port": emptyOr(c.port, "3306"),
		"message": "User created — save the password now, it will not be shown again"}
	if body.Database != "" {
		db, err := validateMySQLIdent("database", body.Database)
		dbOwnerName, _ := a.dbOwner(db)
		if err != nil {
			resp["warning"] = "User created, but grant skipped: " + err.Error()
		} else if !a.owns(p, dbOwnerName) {
			resp["warning"] = "User created, but grant skipped: database not found"
		} else if err := c.execSQL(r.Context(), sqlGrant(user, "localhost", db), "FLUSH PRIVILEGES;"); err != nil {
			resp["warning"] = "User created, but grant failed: " + err.Error()
		} else {
			resp["database"] = db
		}
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (a *app) handleDeleteDBUser(w http.ResponseWriter, r *http.Request) {
	user, err := validateMySQLIdent("user", r.PathValue("name"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if owner, _ := a.dbUserOwner(user); !a.owns(a.principal(r), owner) {
		writeError(w, http.StatusNotFound, "database user not found")
		return
	}
	if err := a.mysql().execSQL(r.Context(), sqlDropUser(user, "localhost")); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	a.forgetDBUser(user)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "User " + user + " deleted"})
}

func (a *app) handleDBUserPassword(w http.ResponseWriter, r *http.Request) {
	user, err := validateMySQLIdent("user", r.PathValue("name"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if owner, _ := a.dbUserOwner(user); !a.owns(a.principal(r), owner) {
		writeError(w, http.StatusNotFound, "database user not found")
		return
	}
	var body struct {
		Password       string `json:"password"`
		GeneratePasswd bool   `json:"generatePassword"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	password := body.Password
	if body.GeneratePasswd || password == "" {
		password, err = generatePassword()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if len(password) < 8 {
		writeError(w, http.StatusBadRequest, "password must be at least 8 characters")
		return
	}
	if err := a.mysql().execSQL(r.Context(), sqlAlterUserPassword(user, "localhost", password)); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": user, "password": password,
		"message": "Password changed — save it now, it will not be shown again"})
}

func (a *app) handleDBGrant(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Database string `json:"database"`
		Revoke   bool   `json:"revoke"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	user, err := validateMySQLIdent("user", body.Username)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	db, err := validateMySQLIdent("database", body.Database)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	p := a.principal(r)
	if owner, _ := a.dbOwner(db); !a.owns(p, owner) {
		writeError(w, http.StatusNotFound, "database not found")
		return
	}
	if owner, _ := a.dbUserOwner(user); !a.owns(p, owner) {
		writeError(w, http.StatusNotFound, "database user not found")
		return
	}
	stmt := sqlGrant(user, "localhost", db)
	action := "granted"
	if body.Revoke {
		stmt = sqlRevoke(user, "localhost", db)
		action = "revoked"
	}
	if err := a.mysql().execSQL(r.Context(), stmt, "FLUSH PRIVILEGES;"); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true,
		"message": fmt.Sprintf("Access %s: %s on %s", action, user, db)})
}

// --- WordPress database provisioning ---

// wpDBNames derives safe db/user names from a domain: wp_example_com
func wpDBNames(domain string) (db, user string) {
	var b strings.Builder
	for _, r := range strings.ToLower(domain) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	base := "wp_" + b.String()
	if len(base) > 32 {
		base = base[:32]
	}
	return base, base
}

// provisionWordPressDB creates DB+user and writes wp-config.php from the
// sample. Returns credentials for one-time display.
func (a *app) provisionWordPressDB(ctx context.Context, site *Website) (map[string]any, error) {
	c := a.mysql()
	db, user := wpDBNames(site.Domain)
	db = a.prefixedIdent(site.Owner, db)
	user = a.prefixedIdent(site.Owner, user)
	password, err := generatePassword()
	if err != nil {
		return nil, err
	}
	if err := c.execSQL(ctx, sqlCreateDatabase(db)); err != nil {
		return nil, err
	}
	a.recordDatabase(db, site.Owner)
	if err := c.execSQL(ctx, sqlCreateUser(user, "localhost", password),
		sqlAlterUserPassword(user, "localhost", password),
		sqlGrant(user, "localhost", db), "FLUSH PRIVILEGES;"); err != nil {
		return nil, err
	}
	a.recordDBUser(user, site.Owner)
	docRoot := a.store.docRoot(site)
	sample, err := os.ReadFile(filepath.Join(docRoot, "wp-config-sample.php"))
	if err != nil {
		return nil, fmt.Errorf("database created but wp-config-sample.php not found: %w", err)
	}
	config := string(sample)
	replacements := map[string]string{
		"database_name_here": db,
		"username_here":      user,
		"password_here":      password,
		"localhost":          emptyOr(c.host, "localhost"),
	}
	for old, newVal := range replacements {
		config = strings.ReplaceAll(config, old, newVal)
	}
	// Replace the placeholder salts with random ones.
	for _, placeholder := range []string{
		"put your unique phrase here",
	} {
		for strings.Contains(config, placeholder) {
			salt, err := randomToken(32)
			if err != nil {
				return nil, err
			}
			config = strings.Replace(config, placeholder, salt, 1)
		}
	}
	if err := os.WriteFile(filepath.Join(docRoot, "wp-config.php"), []byte(config), 0o640); err != nil {
		return nil, fmt.Errorf("database created but writing wp-config.php failed: %w", err)
	}
	return map[string]any{
		"database": db, "username": user, "password": password,
		"host": emptyOr(c.host, "localhost"), "port": emptyOr(c.port, "3306"),
	}, nil
}
