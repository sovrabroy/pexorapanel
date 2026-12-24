package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

type PHPSettings struct {
	MemoryLimitMB    int  `json:"memoryLimitMb"`
	UploadMaxMB      int  `json:"uploadMaxMb"`
	PostMaxMB        int  `json:"postMaxMb"`
	MaxExecutionSecs int  `json:"maxExecutionSecs"`
	DisplayErrors    bool `json:"displayErrors"`
}

func defaultPHPSettings() PHPSettings {
	return PHPSettings{MemoryLimitMB: 256, UploadMaxMB: 64, PostMaxMB: 64, MaxExecutionSecs: 120}
}

func (p PHPSettings) validate() error {
	if p.MemoryLimitMB < 32 || p.MemoryLimitMB > 4096 {
		return errors.New("memory_limit must be between 32 and 4096 MB")
	}
	if p.UploadMaxMB < 1 || p.UploadMaxMB > 2048 {
		return errors.New("upload_max_filesize must be between 1 and 2048 MB")
	}
	if p.PostMaxMB < 1 || p.PostMaxMB > 2048 {
		return errors.New("post_max_size must be between 1 and 2048 MB")
	}
	if p.PostMaxMB < p.UploadMaxMB {
		return errors.New("post_max_size should be at least upload_max_filesize")
	}
	if p.MaxExecutionSecs < 5 || p.MaxExecutionSecs > 3600 {
		return errors.New("max_execution_time must be between 5 and 3600 seconds")
	}
	return nil
}

type Website struct {
	ID           string      `json:"id"`
	Owner        string      `json:"owner"`
	Domain       string      `json:"domain"`
	PHPSettings  PHPSettings `json:"phpSettings"`
	PoolStatus   string      `json:"poolStatus,omitempty"` // generated | applied | php-fpm not installed
	PoolSocket   string      `json:"poolSocket,omitempty"`
	PHPVersion   string      `json:"phpVersion"`
	SSLStatus    string      `json:"sslStatus"`         // not issued | active | self-signed | expired
	SSLType      string      `json:"sslType,omitempty"` // letsencrypt | self-signed
	SSLCertPath  string      `json:"sslCertPath,omitempty"`
	SSLKeyPath   string      `json:"sslKeyPath,omitempty"`
	SSLIssuer    string      `json:"sslIssuer,omitempty"`
	SSLExpiresAt string      `json:"sslExpiresAt,omitempty"`
	ForceHTTPS   bool        `json:"forceHttps"`
	Status       string      `json:"status"` // active | suspended
	CreatedAt    string      `json:"createdAt"`
	// v1.0 site extras
	Redirects      []RedirectRule    `json:"redirects,omitempty"`
	ErrorPages     map[string]string `json:"errorPages,omitempty"` // "404"/"500" -> html (stored in docroot file too)
	DirPrivacy     *DirPrivacy       `json:"dirPrivacy,omitempty"`
	IPRules        []IPRule          `json:"ipRules,omitempty"`
	IsStaging      bool              `json:"isStaging,omitempty"`
	StagingOf      string            `json:"stagingOf,omitempty"`      // production domain
	BackupSchedule string            `json:"backupSchedule,omitempty"` // "" | daily | weekly
	BackupKeep     int               `json:"backupKeep,omitempty"`
	ProxyPort      int               `json:"proxyPort,omitempty"` // app reverse-proxy target
	PublicDir      string            `json:"publicDir,omitempty"` // e.g. public for Laravel
}

// Mailbox is a panel record + generated Postfix/Dovecot config entry.
// PasswordHash is a Dovecot scheme string ({SHA512-CRYPT}$6$... etc.),
// never the plain password.
type Mailbox struct {
	ID           string `json:"id"`
	Owner        string `json:"owner"`
	Address      string `json:"address"`
	Domain       string `json:"domain"`
	PasswordHash string `json:"passwordHash"`
	HashScheme   string `json:"hashScheme"`
	QuotaMB      int    `json:"quotaMb"`
	Status       string `json:"status"` // active | suspended
	CreatedAt    string `json:"createdAt"`
}

type Forwarder struct {
	ID        string `json:"id"`
	Owner     string `json:"owner"`
	Source    string `json:"source"`
	Dest      string `json:"dest"`
	Domain    string `json:"domain"`
	CreatedAt string `json:"createdAt"`
}

type DKIMRecord struct {
	Domain    string `json:"domain"`
	Selector  string `json:"selector"`
	PublicTXT string `json:"publicTxt"` // full TXT value; private key stays on disk 0600
	CreatedAt string `json:"createdAt"`
}

// PanelUser is a non-admin panel account. Password is PBKDF2-hashed
// exactly like the admin record; plain text is shown once at creation.
type PanelUser struct {
	ID               string   `json:"id"`
	Username         string   `json:"username"`
	Email            string   `json:"email"`
	Salt             string   `json:"salt"`
	Hash             string   `json:"hash"`
	Iterations       int      `json:"iterations"`
	Role             string   `json:"role"`             // "user" for panel accounts
	Status           string   `json:"status"`           // active | suspended
	DiskLimitMB      int64    `json:"diskLimitMb"`      // 0 = unlimited
	BandwidthLimitMB int64    `json:"bandwidthLimitMb"` // 0 = unlimited (record-only, see README)
	Package          string   `json:"package,omitempty"`
	SystemStatus     string   `json:"systemStatus"` // record only | system user created
	CreatedAt        string   `json:"createdAt"`
	TOTPSecret       string   `json:"totpSecret,omitempty"`
	TOTPPending      string   `json:"totpPending,omitempty"`
	TOTPEnabled      bool     `json:"totpEnabled,omitempty"`
	RecoveryHashes   []string `json:"recoveryHashes,omitempty"`
}

type CronJob struct {
	ID         string `json:"id"`
	Owner      string `json:"owner"`
	Label      string `json:"label"`
	Schedule   string `json:"schedule"`
	Command    string `json:"command"`
	Email      string `json:"email,omitempty"`
	Enabled    bool   `json:"enabled"`
	LastRunAt  string `json:"lastRunAt,omitempty"`
	LastExit   *int   `json:"lastExit,omitempty"`
	LastOutput string `json:"lastOutput,omitempty"`
	CreatedAt  string `json:"createdAt"`
}

// DBRecord / DBUserRecord track ownership of MySQL objects the panel
// created. Pre-v0.3 databases have no record and belong to the admin.
type DBRecord struct {
	Name      string `json:"name"`
	Owner     string `json:"owner"`
	CreatedAt string `json:"createdAt"`
}

type DBUserRecord struct {
	Name      string `json:"name"`
	Owner     string `json:"owner"`
	CreatedAt string `json:"createdAt"`
}

type storeData struct {
	Websites   []*Website      `json:"websites"`
	Mailboxes  []*Mailbox      `json:"mailboxes"`
	Forwarders []*Forwarder    `json:"forwarders"`
	DKIM       []*DKIMRecord   `json:"dkim"`
	Users      []*PanelUser    `json:"users"`
	CronJobs   []*CronJob      `json:"cronJobs"`
	Databases  []*DBRecord     `json:"databases"`
	DBUsers    []*DBUserRecord `json:"dbUsers"`
	// v1.0
	DNSZones      []*DNSZone        `json:"dnsZones"`
	FTPAccounts   []*FTPAccount     `json:"ftpAccounts"`
	AuditLog      []*AuditEntry     `json:"auditLog"`
	Notifications []*Notification   `json:"notifications"`
	Scans         []*ScanReport     `json:"scans"`
	Quarantine    []*QuarantineItem `json:"quarantine"`
	Migrations    []*MigrationJob   `json:"migrations"`
	Apps          []*PanelApp       `json:"apps"`
	Packages      []*Package        `json:"packages"`
}

type Store struct {
	mu      sync.Mutex
	path    string
	dataDir string
	data    storeData
}

func openStore(dataDir string) (*Store, error) {
	s := &Store{path: filepath.Join(dataDir, "store.json"), dataDir: dataDir}
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.data = storeData{Websites: []*Website{}, Mailboxes: []*Mailbox{},
			Forwarders: []*Forwarder{}, DKIM: []*DKIMRecord{},
			Users: []*PanelUser{}, CronJobs: []*CronJob{},
			Databases: []*DBRecord{}, DBUsers: []*DBUserRecord{},
			DNSZones: []*DNSZone{}, FTPAccounts: []*FTPAccount{},
			AuditLog: []*AuditEntry{}, Notifications: []*Notification{},
			Scans: []*ScanReport{}, Quarantine: []*QuarantineItem{},
			Migrations: []*MigrationJob{}, Apps: []*PanelApp{}, Packages: []*Package{}}
		return s, s.saveLocked()
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &s.data); err != nil {
		return nil, fmt.Errorf("store.json is corrupt: %w", err)
	}
	if s.data.Websites == nil {
		s.data.Websites = []*Website{}
	}
	if s.data.Mailboxes == nil {
		s.data.Mailboxes = []*Mailbox{}
	}
	if s.data.Forwarders == nil {
		s.data.Forwarders = []*Forwarder{}
	}
	if s.data.DKIM == nil {
		s.data.DKIM = []*DKIMRecord{}
	}
	if s.data.Users == nil {
		s.data.Users = []*PanelUser{}
	}
	if s.data.CronJobs == nil {
		s.data.CronJobs = []*CronJob{}
	}
	if s.data.Databases == nil {
		s.data.Databases = []*DBRecord{}
	}
	if s.data.DBUsers == nil {
		s.data.DBUsers = []*DBUserRecord{}
	}
	if s.data.DNSZones == nil {
		s.data.DNSZones = []*DNSZone{}
	}
	if s.data.FTPAccounts == nil {
		s.data.FTPAccounts = []*FTPAccount{}
	}
	if s.data.AuditLog == nil {
		s.data.AuditLog = []*AuditEntry{}
	}
	if s.data.Notifications == nil {
		s.data.Notifications = []*Notification{}
	}
	if s.data.Scans == nil {
		s.data.Scans = []*ScanReport{}
	}
	if s.data.Quarantine == nil {
		s.data.Quarantine = []*QuarantineItem{}
	}
	if s.data.Migrations == nil {
		s.data.Migrations = []*MigrationJob{}
	}
	if s.data.Apps == nil {
		s.data.Apps = []*PanelApp{}
	}
	if s.data.Packages == nil {
		s.data.Packages = []*Package{}
	}
	return s, nil
}

// saveLocked writes atomically: temp file in same dir + rename.
// Caller must hold s.mu (openStore is single-threaded at startup).
func (s *Store) saveLocked() error {
	out, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) listWebsites() []*Website {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Website, len(s.data.Websites))
	copy(out, s.data.Websites)
	return out
}

func (s *Store) getWebsite(id string) *Website {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range s.data.Websites {
		if w.ID == id {
			cp := *w
			return &cp
		}
	}
	return nil
}

func (s *Store) addWebsite(w *Website) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.data.Websites {
		if existing.Domain == w.Domain {
			return fmt.Errorf("domain %s already exists", w.Domain)
		}
	}
	s.data.Websites = append(s.data.Websites, w)
	if err := s.saveLocked(); err != nil {
		s.data.Websites = s.data.Websites[:len(s.data.Websites)-1]
		return err
	}
	return nil
}

func (s *Store) updateWebsite(id string, mutate func(*Website) error) (*Website, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range s.data.Websites {
		if w.ID == id {
			backup := *w
			if err := mutate(w); err != nil {
				*w = backup
				return nil, err
			}
			if err := s.saveLocked(); err != nil {
				*w = backup
				return nil, err
			}
			cp := *w
			return &cp, nil
		}
	}
	return nil, errors.New("website not found")
}

func (s *Store) deleteWebsite(id string) (*Website, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, w := range s.data.Websites {
		if w.ID == id {
			s.data.Websites = append(s.data.Websites[:i], s.data.Websites[i+1:]...)
			if err := s.saveLocked(); err != nil {
				return nil, err
			}
			return w, nil
		}
	}
	return nil, errors.New("website not found")
}

// mutate runs fn against the whole store under lock and persists atomically.
// On error the in-memory state is restored from a JSON snapshot.
func (s *Store) mutate(fn func(*storeData) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	snapshot, err := json.Marshal(s.data)
	if err != nil {
		return err
	}
	if err := fn(&s.data); err != nil {
		json.Unmarshal(snapshot, &s.data)
		return err
	}
	if err := s.saveLocked(); err != nil {
		json.Unmarshal(snapshot, &s.data)
		return err
	}
	return nil
}

func (s *Store) snapshot() storeData {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, _ := json.Marshal(s.data)
	var out storeData
	json.Unmarshal(raw, &out)
	return out
}

// migrateOwners assigns pre-v0.3 records (no owner) to the admin and
// fills PHP setting defaults. Idempotent; persists only when changed.
func (s *Store) migrateOwners(adminUsername string) error {
	return s.mutate(func(d *storeData) error {
		for _, w := range d.Websites {
			if w.Owner == "" {
				w.Owner = adminUsername
			}
			if w.PHPSettings.MemoryLimitMB == 0 {
				w.PHPSettings = defaultPHPSettings()
			}
		}
		for _, m := range d.Mailboxes {
			if m.Owner == "" {
				m.Owner = adminUsername
			}
		}
		for _, f := range d.Forwarders {
			if f.Owner == "" {
				f.Owner = adminUsername
			}
		}
		return nil
	})
}

func (s *Store) getUser(username string) *PanelUser {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.data.Users {
		if u.Username == username {
			cp := *u
			return &cp
		}
	}
	return nil
}

func (s *Store) docRoot(w *Website) string {
	return filepath.Join(s.dataDir, "websites", w.Domain, "public_html")
}

func (s *Store) siteDir(w *Website) string {
	return filepath.Join(s.dataDir, "websites", w.Domain)
}

// --- Validation ---

var domainLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validateDomain(raw string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimSuffix(d, ".")
	if d == "" || len(d) > 253 {
		return "", errors.New("domain is empty or too long")
	}
	if strings.Contains(d, "://") || strings.ContainsAny(d, "/\\:@_ \t") {
		return "", errors.New("enter a bare domain like example.com (no scheme, path or port)")
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", errors.New("domain must contain a dot, like example.com")
	}
	for _, label := range labels {
		if !domainLabelRe.MatchString(label) {
			return "", fmt.Errorf("invalid domain label %q", label)
		}
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 || strings.IndexFunc(tld, func(r rune) bool { return r < 'a' || r > 'z' }) >= 0 {
		return "", errors.New("invalid top-level domain")
	}
	return d, nil
}

var allowedPHPVersions = map[string]bool{"8.1": true, "8.2": true, "8.3": true, "8.4": true}

func newWebsite(domain, phpVersion string) (*Website, error) {
	id, err := randomToken(8)
	if err != nil {
		return nil, err
	}
	return &Website{
		ID:          id,
		Domain:      domain,
		PHPVersion:  phpVersion,
		PHPSettings: defaultPHPSettings(),
		SSLStatus:   "not issued",
		Status:      "active",
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// nginxVhost renders the per-site nginx server block. It is written to
// data/nginx/ always; copied to the system nginx only with --apply-nginx.
// When ForceHTTPS is on and a certificate exists, port 80 redirects to a
// 443 ssl server; the ACME webroot path stays reachable on port 80 so
// Let's Encrypt renewal keeps working.
func nginxVhost(w *Website, docRoot string) string {
	return nginxVhostSuspended(w, docRoot, w.Status == "suspended")
}

// nginxVhostSuspended renders the vhost; when suspended (site or its
// owner), every path serves a clear 503 suspended page instead of files.
func nginxVhostSuspended(w *Website, docRoot string, suspended bool) string {
	head := fmt.Sprintf("# Generated by PexoraPanel v%s for %s — do not edit by hand.\n", version, w.Domain)
	if suspended {
		return head + fmt.Sprintf(`server {
    listen 80;
    listen [::]:80;
    server_name %s www.%s;
    location / {
        default_type text/html;
        return 503 '<!doctype html><title>Account Suspended</title><h1 style="font-family:sans-serif;text-align:center;margin-top:15%%">This account has been suspended</h1><p style="font-family:sans-serif;text-align:center">Please contact your hosting provider.</p>';
    }
}
`, w.Domain, w.Domain)
	}
	https := w.ForceHTTPS && w.SSLCertPath != "" && w.SSLKeyPath != ""
	root := docRoot
	if w.PublicDir != "" {
		root = docRoot + "/" + w.PublicDir
	}
	body := fmt.Sprintf(`    root %s;
    index index.php index.html;

    access_log /var/log/nginx/%s.access.log;
    error_log  /var/log/nginx/%s.error.log;

    location /.well-known/acme-challenge/ {
        root %s;
        try_files $uri =404;
    }

    location / {
        try_files $uri $uri/ /index.php?$args;
    }

    location ~ \.php$ {
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        # Per-site PHP %s FPM pool socket (data/php-fpm/%s.conf)
        fastcgi_pass unix:%s;
    }

    location ~ /\.(?!well-known).* {
        deny all;
    }
`, root, w.Domain, w.Domain, docRoot, w.PHPVersion, w.Domain, poolSocketPath(w)) + renderSiteExtras(w, docRoot)
	if w.ProxyPort > 0 {
		body = fmt.Sprintf(`    access_log /var/log/nginx/%s.access.log;
    error_log  /var/log/nginx/%s.error.log;
    location / {
        proxy_pass http://127.0.0.1:%d;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
`, w.Domain, w.Domain, w.ProxyPort) + renderSiteExtras(w, docRoot)
	}
	if !https {
		return head + fmt.Sprintf(`server {
    listen 80;
    listen [::]:80;
    server_name %s www.%s;
%s}
`, w.Domain, w.Domain, body)
	}
	return head + fmt.Sprintf(`server {
    listen 80;
    listen [::]:80;
    server_name %s www.%s;

    location /.well-known/acme-challenge/ {
        root %s;
    }
    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name %s www.%s;

    ssl_certificate     %s;
    ssl_certificate_key %s;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;

%s}
`, w.Domain, w.Domain, docRoot, w.Domain, w.Domain, w.SSLCertPath, w.SSLKeyPath, body)
}
