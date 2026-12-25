// PexoraPanel v1.1 — free, super-premium hosting control panel.
// Go stdlib only, single binary, frontend embedded via embed.FS.
// No hosting packages, no licence checks: free at first, by design.
package main

import (
	"context"
	"embed"
	"flag"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const version = "1.4.5"

//go:embed web
var webFS embed.FS

type config struct {
	addr            string
	adminAddr       string
	dataDir         string
	adminUser       string
	adminPassword   string
	applyNginx      bool
	nginxDir        string
	terminalEnabled bool
	cookieSecure    bool
	// Panel TLS (v0.2)
	tlsEnabled  bool
	tlsCertFile string
	tlsKeyFile  string
	tlsSelfSign bool
	// SSL / certbot
	letsencryptDir   string
	certbotConfigDir string
	certbotWorkDir   string
	certbotLogsDir   string
	// MySQL/MariaDB
	mysqlBin           string
	mysqlAdminUser     string
	mysqlAdminPassword string
	mysqlHost          string
	mysqlPort          string
	mysqlSocket        string
	phpMyAdminURL      string
	// Email
	mailDir    string
	mailUID    string
	applyMail  bool
	postfixDir string
	dovecotDir string
	webmailURL string
	// Multi-user / PHP pools / cron (v0.3) — apply flags default OFF.
	applyUsers     bool
	applyPHP       bool
	applyCron      bool
	cronRunEnabled bool
	phpFPMDir      string
	userHomeBase   string
	// v1.0
	applyDNS          bool
	bindDir           string
	applyFTP          bool
	ftpDir            string
	nginxLogDir       string
	migrationMaxMB    int64
	updateManifestURL string
	applyApps         bool
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envBool(key string) bool {
	v := strings.ToLower(os.Getenv(key))
	return v == "1" || v == "true" || v == "yes"
}

// envBoolDefault: ON unless explicitly 0/false/no (auto-apply model).
func envBoolDefault(key string) bool {
	v := strings.ToLower(os.Getenv(key))
	return v != "0" && v != "false" && v != "no"
}

func loadConfig() config {
	cfg := config{
		addr:               envOr("PEXORA_ADDR", ":2083"),
		adminAddr:          envOr("PEXORA_ADMIN_ADDR", ":2087"),
		dataDir:            envOr("PEXORA_DATA_DIR", "./data"),
		adminUser:          envOr("PEXORA_ADMIN_USER", "admin"),
		adminPassword:      os.Getenv("PEXORA_ADMIN_PASSWORD"),
		applyNginx:         envBoolDefault("PEXORA_APPLY_NGINX"),
		nginxDir:           envOr("PEXORA_NGINX_DIR", "/etc/nginx/conf.d"),
		terminalEnabled:    os.Getenv("PEXORA_TERMINAL") != "0" && !strings.EqualFold(os.Getenv("PEXORA_TERMINAL"), "false"),
		cookieSecure:       envBool("PEXORA_COOKIE_SECURE"),
		tlsEnabled:         envBool("PEXORA_TLS"),
		tlsCertFile:        os.Getenv("PEXORA_TLS_CERT"),
		tlsKeyFile:         os.Getenv("PEXORA_TLS_KEY"),
		tlsSelfSign:        envBool("PEXORA_TLS_SELF_SIGNED"),
		letsencryptDir:     envOr("PEXORA_LETSENCRYPT_DIR", "/etc/letsencrypt"),
		certbotConfigDir:   os.Getenv("PEXORA_CERTBOT_CONFIG_DIR"),
		certbotWorkDir:     os.Getenv("PEXORA_CERTBOT_WORK_DIR"),
		certbotLogsDir:     os.Getenv("PEXORA_CERTBOT_LOGS_DIR"),
		mysqlBin:           os.Getenv("PEXORA_MYSQL_BIN"),
		mysqlAdminUser:     envOr("PEXORA_MYSQL_ADMIN_USER", "root"),
		mysqlAdminPassword: os.Getenv("PEXORA_MYSQL_ADMIN_PASSWORD"),
		mysqlHost:          os.Getenv("PEXORA_MYSQL_HOST"),
		mysqlPort:          os.Getenv("PEXORA_MYSQL_PORT"),
		mysqlSocket:        os.Getenv("PEXORA_MYSQL_SOCKET"),
		phpMyAdminURL:      os.Getenv("PEXORA_PHPMYADMIN_URL"),
		mailDir:            os.Getenv("PEXORA_MAIL_DIR"),
		mailUID:            os.Getenv("PEXORA_MAIL_UID"),
		applyMail:          envBoolDefault("PEXORA_APPLY_MAIL"),
		postfixDir:         envOr("PEXORA_POSTFIX_DIR", "/etc/postfix"),
		dovecotDir:         envOr("PEXORA_DOVECOT_DIR", "/etc/dovecot"),
		webmailURL:         os.Getenv("PEXORA_WEBMAIL_URL"),
		applyUsers:         envBoolDefault("PEXORA_APPLY_USERS"),
		applyPHP:           envBoolDefault("PEXORA_APPLY_PHP"),
		applyCron:          envBoolDefault("PEXORA_APPLY_CRON"),
		cronRunEnabled:     envBoolDefault("PEXORA_CRON_RUN"),
		phpFPMDir:          os.Getenv("PEXORA_PHP_FPM_DIR"),
		userHomeBase:       os.Getenv("PEXORA_USER_HOME_BASE"),
		applyDNS:           envBoolDefault("PEXORA_APPLY_DNS"),
		bindDir:            os.Getenv("PEXORA_BIND_DIR"),
		applyFTP:           envBoolDefault("PEXORA_APPLY_FTP"),
		ftpDir:             os.Getenv("PEXORA_FTP_DIR"),
		nginxLogDir:        os.Getenv("PEXORA_NGINX_LOG_DIR"),
		updateManifestURL:  os.Getenv("PEXORA_UPDATE_MANIFEST_URL"),
		applyApps:          envBoolDefault("PEXORA_APPLY_APPS"),
	}
	if v := os.Getenv("PEXORA_MIGRATION_MAX_MB"); v != "" {
		var n int64
		for _, c := range v {
			if c >= '0' && c <= '9' {
				n = n*10 + int64(c-'0')
			}
		}
		cfg.migrationMaxMB = n
	}
	if cfg.tlsCertFile != "" && cfg.tlsKeyFile != "" {
		cfg.tlsEnabled = true
	}
	if cfg.tlsSelfSign {
		cfg.tlsEnabled = true
	}
	if cfg.tlsEnabled {
		// Secure cookies by default once the panel itself serves HTTPS,
		// unless the operator explicitly set PEXORA_COOKIE_SECURE.
		if os.Getenv("PEXORA_COOKIE_SECURE") == "" {
			cfg.cookieSecure = true
		}
	}
	flag.StringVar(&cfg.addr, "addr", cfg.addr, "listen address (env PEXORA_ADDR)")
	flag.StringVar(&cfg.dataDir, "data-dir", cfg.dataDir, "data directory (env PEXORA_DATA_DIR)")
	flag.BoolVar(&cfg.applyNginx, "apply-nginx", cfg.applyNginx,
		"also copy vhosts to system nginx and reload if nginx -t passes (env PEXORA_APPLY_NGINX)")
	flag.BoolVar(&cfg.tlsEnabled, "tls", cfg.tlsEnabled,
		"serve panel over HTTPS (env PEXORA_TLS; cert/key via PEXORA_TLS_CERT/KEY or PEXORA_TLS_SELF_SIGNED=1)")
	flag.Parse()
	return cfg
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg := loadConfig()

	absData, err := filepath.Abs(cfg.dataDir)
	if err != nil {
		logger.Error("bad data dir", "err", err)
		os.Exit(1)
	}
	cfg.dataDir = absData
	for _, dir := range []string{cfg.dataDir, filepath.Join(cfg.dataDir, "websites"),
		filepath.Join(cfg.dataDir, "nginx"), filepath.Join(cfg.dataDir, "backups"),
		filepath.Join(cfg.dataDir, "ssl"), filepath.Join(cfg.dataDir, "mail"),
		filepath.Join(cfg.dataDir, "mail-config"), filepath.Join(cfg.dataDir, "dkim"),
		filepath.Join(cfg.dataDir, "users"), filepath.Join(cfg.dataDir, "cron"),
		filepath.Join(cfg.dataDir, "php-fpm"), filepath.Join(cfg.dataDir, "logs"),
		filepath.Join(cfg.dataDir, "dns"), filepath.Join(cfg.dataDir, "ftp"),
		filepath.Join(cfg.dataDir, "quarantine"), filepath.Join(cfg.dataDir, "migrations"),
		filepath.Join(cfg.dataDir, "apps"), filepath.Join(cfg.dataDir, "systemd")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			logger.Error("cannot create data dir", "dir", dir, "err", err)
			os.Exit(1)
		}
	}

	admin, generatedPassword, err := loadOrCreateAdmin(cfg.dataDir, cfg.adminUser, cfg.adminPassword)
	if err != nil {
		logger.Error("admin setup failed", "err", err)
		os.Exit(1)
	}
	if generatedPassword != "" {
		// Printed exactly once, on first run only. Save it now.
		logger.Info("first run: admin account created — SAVE THIS PASSWORD, it will not be shown again",
			"username", admin.Username, "password", generatedPassword)
	}

	store, err := openStore(cfg.dataDir)
	if err != nil {
		logger.Error("store open failed", "err", err)
		os.Exit(1)
	}
	if err := store.migrateOwners(admin.Username); err != nil {
		logger.Error("store migration failed", "err", err)
		os.Exit(1)
	}

	a := &app{cfg: cfg, store: store, admin: admin,
		sessions: newSessionStore(), limiter: newLoginLimiter()}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", a.handleHealth)
	mux.HandleFunc("POST /api/login", a.handleLogin)
	mux.HandleFunc("POST /api/logout", a.auth(a.handleLogout))
	mux.HandleFunc("GET /api/me", a.auth(a.handleMe))
	mux.HandleFunc("GET /api/dashboard", a.auth(a.handleDashboard))
	mux.HandleFunc("GET /api/websites", a.auth(a.handleListWebsites))
	mux.HandleFunc("POST /api/websites", a.auth(a.handleCreateWebsite))
	mux.HandleFunc("PATCH /api/websites/{id}", a.auth(a.handleUpdateWebsite))
	mux.HandleFunc("DELETE /api/websites/{id}", a.auth(a.handleDeleteWebsite))
	mux.HandleFunc("POST /api/websites/{id}/wordpress", a.auth(a.handleInstallWordPress))
	mux.HandleFunc("GET /api/files", a.auth(a.handleListFiles))
	mux.HandleFunc("POST /api/files/upload", a.auth(a.handleUploadFile))
	mux.HandleFunc("GET /api/files/download", a.auth(a.handleDownloadFile))
	mux.HandleFunc("GET /api/files/content", a.auth(a.handleReadFileContent))
	mux.HandleFunc("PUT /api/files/content", a.auth(a.handleWriteFileContent))
	mux.HandleFunc("POST /api/files/rename", a.auth(a.handleRenameFile))
	mux.HandleFunc("POST /api/files/extract", a.auth(a.handleExtractFile))
	mux.HandleFunc("POST /api/files/compress", a.auth(a.handleCompressFile))
	mux.HandleFunc("POST /api/files/new-folder", a.auth(a.handleNewFolder))
	mux.HandleFunc("POST /api/files/new-file", a.auth(a.handleNewFile))
	mux.HandleFunc("POST /api/files/copy", a.auth(a.handleCopyFile))
	mux.HandleFunc("POST /api/files/move", a.auth(a.handleMoveFile))
	mux.HandleFunc("POST /api/files/chmod", a.auth(a.handleChmod))
	mux.HandleFunc("GET /api/files/view", a.auth(a.handleViewFile))
	mux.HandleFunc("POST /api/files/trash", a.auth(a.handleTrashFile))
	mux.HandleFunc("GET /api/files/trash", a.auth(a.handleListTrash))
	mux.HandleFunc("POST /api/files/trash/restore", a.auth(a.handleRestoreTrash))
	mux.HandleFunc("POST /api/files/trash/empty", a.auth(a.handleEmptyTrash))
	mux.HandleFunc("DELETE /api/files", a.auth(a.handleDeleteFile))
	mux.HandleFunc("GET /api/backups", a.auth(a.handleListBackups))
	mux.HandleFunc("POST /api/backups", a.auth(a.handleCreateBackup))
	mux.HandleFunc("GET /api/backups/download", a.auth(a.handleDownloadBackup))
	mux.HandleFunc("DELETE /api/backups", a.auth(a.handleDeleteBackup))
	mux.HandleFunc("POST /api/backups/restore", a.auth(a.handleRestoreBackup))
	mux.HandleFunc("GET /api/services", a.auth(a.handleServices))
	mux.HandleFunc("GET /api/admin/extras", a.auth(a.handleExtras))
	mux.HandleFunc("POST /api/admin/extras/litespeed", a.auth(a.handleInstallLiteSpeed))
	mux.HandleFunc("POST /api/admin/extras/cloudlinux", a.auth(a.handleInstallCloudLinux))
	mux.HandleFunc("POST /api/admin/extras/{id}", a.auth(a.handleInstallExtra))
	mux.HandleFunc("POST /api/services/{name}/restart", a.auth(a.handleRestartService))
	mux.HandleFunc("POST /api/terminal", a.auth(a.handleTerminal))
	// SSL (v0.2)
	mux.HandleFunc("GET /api/ssl", a.auth(a.handleSSLStatus))
	mux.HandleFunc("POST /api/websites/{id}/ssl/letsencrypt", a.auth(a.handleSSLIssueLetsEncrypt))
	mux.HandleFunc("POST /api/websites/{id}/ssl/self-signed", a.auth(a.handleSSLSelfSigned))
	mux.HandleFunc("POST /api/websites/{id}/ssl/renew", a.auth(a.handleSSLRenew))
	mux.HandleFunc("DELETE /api/websites/{id}/ssl", a.auth(a.handleSSLDelete))
	mux.HandleFunc("POST /api/websites/{id}/ssl/force-https", a.auth(a.handleSSLForceHTTPS))
	// MySQL/MariaDB (v0.2)
	mux.HandleFunc("GET /api/databases", a.auth(a.handleDatabasesStatus))
	mux.HandleFunc("POST /api/databases", a.auth(a.handleCreateDatabase))
	mux.HandleFunc("DELETE /api/databases/{name}", a.auth(a.handleDeleteDatabase))
	mux.HandleFunc("POST /api/databases/users", a.auth(a.handleCreateDBUser))
	mux.HandleFunc("DELETE /api/databases/users/{name}", a.auth(a.handleDeleteDBUser))
	mux.HandleFunc("POST /api/databases/users/{name}/password", a.auth(a.handleDBUserPassword))
	mux.HandleFunc("POST /api/databases/grant", a.auth(a.handleDBGrant))
	// Email (v0.2)
	mux.HandleFunc("GET /api/email", a.auth(a.handleMailStatus))
	mux.HandleFunc("POST /api/email/mailboxes", a.auth(a.handleCreateMailbox))
	mux.HandleFunc("PATCH /api/email/mailboxes/{id}", a.auth(a.handleUpdateMailbox))
	mux.HandleFunc("DELETE /api/email/mailboxes/{id}", a.auth(a.handleDeleteMailbox))
	mux.HandleFunc("POST /api/email/mailboxes/{id}/webmail", a.auth(a.handleWebmailSSO))
	mux.HandleFunc("POST /api/email/forwarders", a.auth(a.handleCreateForwarder))
	mux.HandleFunc("DELETE /api/email/forwarders/{id}", a.auth(a.handleDeleteForwarder))
	mux.HandleFunc("GET /api/email/dns", a.auth(a.handleDNSRecords))
	// Users + account + cron (v0.3)
	mux.HandleFunc("GET /api/packages", a.auth(a.handleListPackages))
	mux.HandleFunc("POST /api/packages", a.auth(a.handleCreatePackage))
	mux.HandleFunc("PATCH /api/packages/{id}", a.auth(a.handleUpdatePackage))
	mux.HandleFunc("DELETE /api/packages/{id}", a.auth(a.handleDeletePackage))
	mux.HandleFunc("GET /api/users", a.auth(a.handleListUsers))
	mux.HandleFunc("POST /api/users", a.auth(a.handleCreateUser))
	mux.HandleFunc("PATCH /api/users/{username}", a.auth(a.handleUpdateUser))
	mux.HandleFunc("DELETE /api/users/{username}", a.auth(a.handleDeleteUser))
	mux.HandleFunc("GET /api/account", a.auth(a.handleMyAccount))
	mux.HandleFunc("POST /api/account/password", a.auth(a.handleChangeMyPassword))
	mux.HandleFunc("GET /api/cron", a.auth(a.handleListCron))
	mux.HandleFunc("POST /api/cron", a.auth(a.handleCreateCron))
	mux.HandleFunc("PATCH /api/cron/{id}", a.auth(a.handleUpdateCron))
	mux.HandleFunc("DELETE /api/cron/{id}", a.auth(a.handleDeleteCron))
	mux.HandleFunc("POST /api/cron/{id}/run", a.auth(a.handleRunCron))

	// v1.0: DNS, migration, scanner, staging, FTP, 2FA, extras
	mux.HandleFunc("GET /api/dns/zones", a.auth(a.handleListZones))
	mux.HandleFunc("GET /api/dns/zones/{domain}", a.auth(a.handleGetZone))
	mux.HandleFunc("POST /api/dns/zones/{domain}/records", a.auth(a.handleAddDNSRecord))
	mux.HandleFunc("PATCH /api/dns/zones/{domain}/records/{id}", a.auth(a.handleUpdateDNSRecord))
	mux.HandleFunc("DELETE /api/dns/zones/{domain}/records/{id}", a.auth(a.handleDeleteDNSRecord))
	mux.HandleFunc("GET /api/dns/zones/{domain}/export", a.auth(a.handleExportZone))
	mux.HandleFunc("POST /api/dns/zones/{domain}/import", a.auth(a.handleImportZone))
	mux.HandleFunc("POST /api/migration/upload", a.auth(a.handleUploadMigration))
	mux.HandleFunc("GET /api/migration", a.auth(a.handleListMigrations))
	mux.HandleFunc("POST /api/migration/{id}/import", a.auth(a.handleImportMigration))
	mux.HandleFunc("DELETE /api/migration/{id}", a.auth(a.handleDeleteMigration))
	mux.HandleFunc("POST /api/scanner/scan", a.auth(a.handleScan))
	mux.HandleFunc("GET /api/scanner/scans", a.auth(a.handleListScans))
	mux.HandleFunc("POST /api/scanner/quarantine", a.auth(a.handleQuarantine))
	mux.HandleFunc("GET /api/scanner/quarantine", a.auth(a.handleListQuarantine))
	mux.HandleFunc("POST /api/scanner/quarantine/{id}/restore", a.auth(a.handleRestoreQuarantine))
	mux.HandleFunc("DELETE /api/scanner/quarantine/{id}", a.auth(a.handleDeleteQuarantine))
	mux.HandleFunc("POST /api/websites/{id}/staging", a.auth(a.handleCreateStaging))
	mux.HandleFunc("POST /api/websites/{id}/staging/push", a.auth(a.handlePushStaging))
	mux.HandleFunc("GET /api/websites/{id}/extras", a.auth(a.handleSiteExtras))
	mux.HandleFunc("POST /api/websites/{id}/redirects", a.auth(a.handleAddRedirect))
	mux.HandleFunc("DELETE /api/websites/{id}/redirects/{rid}", a.auth(a.handleDeleteRedirect))
	mux.HandleFunc("POST /api/websites/{id}/error-page", a.auth(a.handleErrorPage))
	mux.HandleFunc("POST /api/websites/{id}/dir-privacy", a.auth(a.handleDirPrivacy))
	mux.HandleFunc("POST /api/websites/{id}/ip-rules", a.auth(a.handleIPRules))
	mux.HandleFunc("DELETE /api/websites/{id}/ip-rules/{rid}", a.auth(a.handleIPRules))
	mux.HandleFunc("POST /api/websites/{id}/backup-schedule", a.auth(a.handleBackupSchedule))
	mux.HandleFunc("GET /api/ftp", a.auth(a.handleListFTP))
	mux.HandleFunc("POST /api/ftp", a.auth(a.handleCreateFTP))
	mux.HandleFunc("DELETE /api/ftp/{id}", a.auth(a.handleDeleteFTP))
	mux.HandleFunc("POST /api/account/2fa/enroll", a.auth(a.handle2FAEnroll))
	mux.HandleFunc("POST /api/account/2fa/verify", a.auth(a.handle2FAVerify))
	mux.HandleFunc("POST /api/account/2fa/disable", a.auth(a.handle2FADisable))
	mux.HandleFunc("GET /api/bandwidth", a.auth(a.handleBandwidth))
	mux.HandleFunc("GET /api/audit", a.auth(a.handleAuditLog))
	mux.HandleFunc("GET /api/notifications", a.auth(a.handleNotifications))
	mux.HandleFunc("POST /api/notifications/read", a.auth(a.handleMarkNotificationsRead))
	mux.HandleFunc("GET /api/update/check", a.auth(a.handleUpdateCheck))

	mux.HandleFunc("GET /api/apps", a.auth(a.handleListApps))
	mux.HandleFunc("POST /api/apps", a.auth(a.handleCreateApp))
	mux.HandleFunc("GET /api/apps/runtimes", a.auth(a.handleRuntimes))
	mux.HandleFunc("POST /api/apps/{id}/start", a.auth(a.handleAppStart))
	mux.HandleFunc("POST /api/apps/{id}/stop", a.auth(a.handleAppStop))
	mux.HandleFunc("POST /api/apps/{id}/restart", a.auth(a.handleAppRestart))
	mux.HandleFunc("DELETE /api/apps/{id}", a.auth(a.handleDeleteApp))
	mux.HandleFunc("GET /api/apps/{id}/logs", a.auth(a.handleAppLogs))
	mux.HandleFunc("GET /api/apps/{id}/env", a.auth(a.handleAppEnvGet))
	mux.HandleFunc("PUT /api/apps/{id}/env", a.auth(a.handleAppEnvPut))
	mux.HandleFunc("POST /api/apps/{id}/deploy/zip", a.auth(a.handleAppDeployZip))
	mux.HandleFunc("POST /api/apps/{id}/deploy/git", a.auth(a.handleAppDeployGit))
	mux.HandleFunc("POST /api/apps/{id}/install-deps", a.auth(a.handleAppInstallDeps))

	webRoot, err := fs.Sub(webFS, "web")
	if err != nil {
		logger.Error("embedded web FS failed", "err", err)
		os.Exit(1)
	}
	mux.Handle("GET /", http.FileServer(http.FS(webRoot)))

	adminSplit := cfg.adminAddr != "" && cfg.adminAddr != "off" && cfg.adminAddr != cfg.addr
	userMode := "combined"
	if adminSplit {
		userMode = "user"
	}
	srv := &http.Server{
		Addr:              cfg.addr,
		Handler:           withPanelMode(userMode, securityHeaders(requestLogger(logger, mux))),
		ReadHeaderTimeout: 10 * time.Second,
	}
	var adminSrv *http.Server
	if adminSplit {
		adminSrv = &http.Server{
			Addr:              cfg.adminAddr,
			Handler:           withPanelMode("admin", securityHeaders(requestLogger(logger, mux))),
			ReadHeaderTimeout: 10 * time.Second,
		}
	}

	// Panel TLS: explicit cert/key, or auto self-signed into the data dir.
	tlsCert, tlsKey := cfg.tlsCertFile, cfg.tlsKeyFile
	if cfg.tlsEnabled && (tlsCert == "" || tlsKey == "") {
		var err error
		tlsCert, tlsKey, err = ensurePanelSelfSigned(cfg.dataDir)
		if err != nil {
			logger.Error("panel TLS self-signed setup failed", "err", err)
			os.Exit(1)
		}
		logger.Warn("panel HTTPS uses a SELF-SIGNED certificate — browsers will warn until you set PEXORA_TLS_CERT/PEXORA_TLS_KEY to a real certificate",
			"cert", tlsCert)
	}
	go func() {
		scheme := "http"
		if cfg.tlsEnabled {
			scheme = "https"
		} else {
			logger.Warn("panel serving plain HTTP — enable HTTPS with PEXORA_TLS_SELF_SIGNED=1 or PEXORA_TLS_CERT/PEXORA_TLS_KEY before exposing it to the internet")
		}
		logger.Info("PexoraPanel listening", "version", version, "userAddr", cfg.addr, "adminAddr", cfg.adminAddr, "scheme", scheme,
			"dataDir", cfg.dataDir, "applyNginx", cfg.applyNginx, "applyMail", cfg.applyMail,
			"applyUsers", cfg.applyUsers, "applyPHP", cfg.applyPHP, "applyCron", cfg.applyCron,
			"terminal", cfg.terminalEnabled)
		var err error
		if cfg.tlsEnabled {
			err = srv.ListenAndServeTLS(tlsCert, tlsKey)
		} else {
			err = srv.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			logger.Error("server failed", "err", err)
			os.Exit(1)
		}
	}()

	if adminSrv != nil {
		go func() {
			var err error
			if cfg.tlsEnabled {
				err = adminSrv.ListenAndServeTLS(tlsCert, tlsKey)
			} else {
				err = adminSrv.ListenAndServe()
			}
			if err != nil && err != http.ErrServerClosed {
				logger.Error("admin server failed", "err", err)
				os.Exit(1)
			}
		}()
	}

	go func() { // re-apply all website vhosts to system nginx on startup
		if cfg.applyNginx {
			for _, site := range a.store.listWebsites() {
				a.writePoolAndVhost(site)
			}
		}
	}()
	go func() { // scheduled backups + system notifications, hourly
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for range t.C {
			a.runScheduledBackups(false)
			a.generateSystemNotifications()
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	logger.Info("shutting down")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if adminSrv != nil {
		_ = adminSrv.Shutdown(ctx)
	}
	if err := srv.Shutdown(ctx); err != nil {
		logger.Error("graceful shutdown failed", "err", err)
		os.Exit(1)
	}
}

// Panel modes (v1.1, WHM-style split): the user panel listens on
// PEXORA_ADDR (default :2083) and the admin panel on PEXORA_ADMIN_ADDR
// (default :2087). Admin accounts can only sign in on the admin port and
// user accounts only on the user port. Set PEXORA_ADMIN_ADDR=off for the
// old single-port combined panel.
type panelModeKey struct{}

func panelModeOf(r *http.Request) string {
	if m, ok := r.Context().Value(panelModeKey{}).(string); ok && m != "" {
		return m
	}
	return "combined"
}

func withPanelMode(mode string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), panelModeKey{}, mode)))
	})
}

// sessionCookieName keeps user/admin sessions apart: cookies ignore ports,
// so one shared name would let the two panels overwrite each other.
func sessionCookieName(mode string) string {
	switch mode {
	case "admin":
		return "pexora_admin_session"
	case "user":
		return "pexora_user_session"
	default:
		return "pexora_session"
	}
}

// toolsURL builds the phpMyAdmin/webmail URL on the tools port (2086)
// served by nginx, using the same host the panel was reached on.
func toolsURL(r *http.Request, path string) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return "https://" + host + ":2086" + path
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func requestLogger(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		// Path only — never log query strings or bodies (no secrets in logs).
		logger.Info("request", "method", r.Method, "path", r.URL.Path,
			"ms", time.Since(start).Milliseconds())
	})
}
