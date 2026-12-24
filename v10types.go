package main

// PexoraPanel v1.0 shared types + audit/notification helpers.

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type RedirectRule struct {
	ID        string `json:"id"`
	Source    string `json:"source"` // /old-path
	Target    string `json:"target"` // https://... or /new
	Code      int    `json:"code"`   // 301 | 302
	CreatedAt string `json:"createdAt"`
}

type DirPrivacy struct {
	Path     string `json:"path"` // /admin
	Username string `json:"username"`
	Hash     string `json:"hash"` // apr1/sha crypt for nginx auth_basic; never plain
	Enabled  bool   `json:"enabled"`
}

type IPRule struct {
	ID     string `json:"id"`
	IP     string `json:"ip"`     // IP or CIDR
	Action string `json:"action"` // allow | deny
}

type DNSRecord struct {
	ID       string `json:"id"`
	Name     string `json:"name"` // @, www, mail, _dmarc...
	Type     string `json:"type"`
	Value    string `json:"value"`
	TTL      int    `json:"ttl"`
	Priority int    `json:"priority,omitempty"`
}

type DNSZone struct {
	Domain    string       `json:"domain"`
	Owner     string       `json:"owner"`
	Serial    int64        `json:"serial"`
	Records   []*DNSRecord `json:"records"`
	Status    string       `json:"status"` // generated | applied | bind not installed
	CreatedAt string       `json:"createdAt"`
	UpdatedAt string       `json:"updatedAt"`
}

type FTPAccount struct {
	ID           string `json:"id"`
	Owner        string `json:"owner"`
	Username     string `json:"username"` // user@domain style login name stored bare
	Domain       string `json:"domain"`
	HomeDir      string `json:"homeDir"` // relative to docroot, "/" = docroot
	PasswordHash string `json:"passwordHash"`
	Status       string `json:"status"`
	CreatedAt    string `json:"createdAt"`
}

type AuditEntry struct {
	ID     string `json:"id"`
	At     string `json:"at"`
	Actor  string `json:"actor"`
	Role   string `json:"role"`
	Action string `json:"action"`
	Target string `json:"target,omitempty"`
	Detail string `json:"detail,omitempty"` // never contains secrets
	IP     string `json:"ip,omitempty"`
}

type Notification struct {
	ID        string `json:"id"`
	Owner     string `json:"owner"` // username; admin sees own + system
	Kind      string `json:"kind"`  // ssl | backup | scan | disk | migration | system
	Title     string `json:"title"`
	Body      string `json:"body"`
	Read      bool   `json:"read"`
	CreatedAt string `json:"createdAt"`
}

type ScanFinding struct {
	Severity string `json:"severity"` // critical | high | medium | low
	File     string `json:"file"`     // relative to docroot
	Line     int    `json:"line,omitempty"`
	Rule     string `json:"rule"`
	Snippet  string `json:"snippet,omitempty"`
	Advice   string `json:"advice"`
}

type ScanReport struct {
	ID         string         `json:"id"`
	Owner      string         `json:"owner"`
	Domain     string         `json:"domain"`
	StartedAt  string         `json:"startedAt"`
	FinishedAt string         `json:"finishedAt"`
	FilesSeen  int            `json:"filesSeen"`
	ClamAV     string         `json:"clamAv"` // not installed | clean | infected: n | error: ...
	Findings   []*ScanFinding `json:"findings"`
	Summary    string         `json:"summary"`
}

type QuarantineItem struct {
	ID          string `json:"id"`
	Owner       string `json:"owner"`
	Domain      string `json:"domain"`
	OrigRel     string `json:"origRel"`
	StoredName  string `json:"storedName"`
	Reason      string `json:"reason"`
	Quarantined string `json:"quarantinedAt"`
}

type MigrationItem struct {
	Kind   string `json:"kind"` // website|database|mailbox|cron|dns|ftp|ssl
	Name   string `json:"name"`
	Status string `json:"status"` // ok|skipped|failed|conflict
	Detail string `json:"detail,omitempty"`
}

type MigrationJob struct {
	ID         string           `json:"id"`
	Owner      string           `json:"owner"` // panel user who uploaded (admin usually)
	TargetUser string           `json:"targetUser,omitempty"`
	FileName   string           `json:"fileName"`
	Status     string           `json:"status"` // uploaded|analyzed|imported|failed
	CreatedAt  string           `json:"createdAt"`
	Analysis   *MigrationReport `json:"analysis,omitempty"`
	Results    []*MigrationItem `json:"results,omitempty"`
	ResetList  []string         `json:"resetList,omitempty"` // mailbox/ftp logins needing new passwords
}

type MigrationReport struct {
	CPUser      string   `json:"cpUser"`
	Primary     string   `json:"primaryDomain"`
	Addon       []string `json:"addonDomains"`
	Subdomains  []string `json:"subdomains"`
	DocRoots    []string `json:"docRoots"`
	Databases   []string `json:"databases"`
	SQLDumps    []string `json:"sqlDumps"`
	Mailboxes   []string `json:"mailboxes"`
	CronJobs    int      `json:"cronJobs"`
	DNSZones    []string `json:"dnsZones"`
	FTPAccounts []string `json:"ftpAccounts"`
	SSLCerts    []string `json:"sslCerts"`
	Files       int      `json:"files"`
	Bytes       int64    `json:"bytes"`
	Conflicts   []string `json:"conflicts"`
	Warnings    []string `json:"warnings"`
}

type PanelApp struct {
	ID           string            `json:"id"`
	Owner        string            `json:"owner"`
	Name         string            `json:"name"`
	Domain       string            `json:"domain"`
	Runtime      string            `json:"runtime"` // node | python | php
	Version      string            `json:"version,omitempty"`
	Template     string            `json:"template,omitempty"`
	StartCommand string            `json:"startCommand"`
	Port         int               `json:"port"`
	Env          map[string]string `json:"env,omitempty"` // values masked in API views
	Status       string            `json:"status"`        // stopped | running | not-installed | error
	PID          int               `json:"pid,omitempty"`
	GitURL       string            `json:"gitUrl,omitempty"`
	GitBranch    string            `json:"gitBranch,omitempty"`
	CreatedAt    string            `json:"createdAt"`
}

func nowUTC() string { return time.Now().UTC().Format(time.RFC3339) }

func (a *app) audit(actor, role, action, target, detail, ip string) {
	id, _ := randomToken(8)
	// Strip anything that looks like a secret assignment, defence in depth.
	for _, k := range []string{"password=", "password:", "secret=", "token="} {
		if i := strings.Index(strings.ToLower(detail), k); i >= 0 {
			detail = detail[:i] + k + "[redacted]"
		}
	}
	_ = a.store.mutate(func(d *storeData) error {
		d.AuditLog = append(d.AuditLog, &AuditEntry{ID: id, At: nowUTC(),
			Actor: actor, Role: role, Action: action, Target: target, Detail: detail, IP: ip})
		if len(d.AuditLog) > 2000 { // keep last 2000
			d.AuditLog = d.AuditLog[len(d.AuditLog)-2000:]
		}
		return nil
	})
}

func (a *app) notify(owner, kind, title, body string) {
	id, _ := randomToken(8)
	_ = a.store.mutate(func(d *storeData) error {
		d.Notifications = append(d.Notifications, &Notification{ID: id, Owner: owner,
			Kind: kind, Title: title, Body: body, CreatedAt: nowUTC()})
		if len(d.Notifications) > 500 {
			d.Notifications = d.Notifications[len(d.Notifications)-500:]
		}
		return nil
	})
}

// copyTree copies src dir into dst (created), skipping symlinks.
// Returns file count. Used by staging + migration.
func copyTree(src, dst string) (int, error) {
	count := 0
	err := filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil // never follow/copy symlinks
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, info.Mode().Perm())
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			return err
		}
		count++
		return out.Close()
	})
	return count, err
}

func dirFileCount(root string) (int, int64) {
	n := 0
	var bytes int64
	filepath.Walk(root, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			n++
			bytes += info.Size()
		}
		return nil
	})
	return n, bytes
}

func truncStr(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

var _ = fmt.Sprintf
