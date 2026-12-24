package main

// SSL: Let's Encrypt via certbot (webroot), self-signed certs generated
// in Go, force-HTTPS vhosts, and the panel's own TLS listener helpers.
// Every exec runs without a shell and with validated arguments; when
// certbot is missing the API says so honestly instead of faking success.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// --- Certificate generation / parsing (pure Go, testable) ---

// generateSelfSignedCert creates an RSA-2048 self-signed certificate for
// the given DNS names (and IPs). Returns PEM cert + PEM key.
func generateSelfSignedCert(dnsNames []string, ips []net.IP, days int) (certPEM, keyPEM []byte, err error) {
	if days <= 0 {
		days = 365
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	cn := "localhost"
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"PexoraPanel self-signed"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Duration(days) * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return certPEM, keyPEM, nil
}

type certInfo struct {
	Issuer    string
	ExpiresAt time.Time
	DaysLeft  int
	Expired   bool
}

// parseCertFile reads the first PEM certificate in a file and reports
// issuer + expiry from the actual certificate.
func parseCertFile(path string) (*certInfo, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no PEM certificate found in " + path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	days := int(time.Until(cert.NotAfter).Hours() / 24)
	return &certInfo{
		Issuer:    cert.Issuer.CommonName,
		ExpiresAt: cert.NotAfter,
		DaysLeft:  days,
		Expired:   time.Now().After(cert.NotAfter),
	}, nil
}

// ensurePanelSelfSigned returns cert/key paths for the panel TLS listener,
// generating a self-signed pair into the data dir (key mode 0600) if absent.
func ensurePanelSelfSigned(dataDir string) (certPath, keyPath string, err error) {
	dir := filepath.Join(dataDir, "panel-tls")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	certPath = filepath.Join(dir, "panel.crt")
	keyPath = filepath.Join(dir, "panel.key")
	if _, err := os.Stat(certPath); err == nil {
		if _, err := os.Stat(keyPath); err == nil {
			return certPath, keyPath, nil
		}
	}
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	if hostname, herr := os.Hostname(); herr == nil && hostname != "" {
		if addrs, lerr := net.LookupIP(hostname); lerr == nil {
			ips = append(ips, addrs...)
		}
	}
	certPEM, keyPEM, err := generateSelfSignedCert([]string{"localhost"}, ips, 825)
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}

// --- Email validation (shared by SSL contact + mail) ---

func validateEmail(raw string) (string, error) {
	addr := strings.ToLower(strings.TrimSpace(raw))
	parts := strings.Split(addr, "@")
	if len(parts) != 2 {
		return "", errors.New("enter a valid email address")
	}
	local, domain := parts[0], parts[1]
	if local == "" || len(local) > 64 || strings.ContainsAny(local, " \t/\\:;<>\"'()[]") ||
		strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return "", errors.New("invalid email local part")
	}
	if _, err := validateDomain(domain); err != nil {
		return "", fmt.Errorf("invalid email domain: %w", err)
	}
	return addr, nil
}

// --- certbot ---

func certbotAvailable() bool {
	_, err := exec.LookPath("certbot")
	return err == nil
}

// certbotIssue runs certbot certonly --webroot for domain + www.domain.
// No shell; domain/email already validated by callers.
func (a *app) certbotIssue(ctx context.Context, site *Website, email string) (certPath, keyPath string, err error) {
	if !certbotAvailable() {
		return "", "", errors.New("certbot is not installed on this server — install it (the PexoraPanel installer does: apt/dnf install certbot) and try again; no certificate was issued")
	}
	a.ensureSitePerms(site)
	docRoot := a.store.docRoot(site)
	if err := os.MkdirAll(filepath.Join(docRoot, ".well-known", "acme-challenge"), 0o755); err != nil {
		return "", "", err
	}
	// Include www only when it resolves to the same IPs as the domain;
	// a stale www record elsewhere must not fail the whole certificate.
	domains := []string{site.Domain}
	if sameResolvedIPs(site.Domain, "www."+site.Domain) {
		domains = append(domains, "www."+site.Domain)
	}
	args := []string{"certonly", "--webroot", "-w", docRoot}
	for _, d := range domains {
		args = append(args, "-d", d)
	}
	args = append(args,
		"--cert-name", site.Domain,
		"--non-interactive", "--agree-tos", "--keep-until-expiring")
	if email != "" {
		args = append(args, "-m", email)
	} else {
		args = append(args, "--register-unsafely-without-email")
	}
	if a.cfg.certbotConfigDir != "" {
		args = append(args, "--config-dir", a.cfg.certbotConfigDir)
	}
	if a.cfg.certbotWorkDir != "" {
		args = append(args, "--work-dir", a.cfg.certbotWorkDir)
	}
	if a.cfg.certbotLogsDir != "" {
		args = append(args, "--logs-dir", a.cfg.certbotLogsDir)
	}
	ctx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	out, runErr := exec.CommandContext(ctx, "certbot", args...).CombinedOutput()
	liveDir := filepath.Join(a.cfg.letsencryptDir, "live", site.Domain)
	certPath = filepath.Join(liveDir, "fullchain.pem")
	keyPath = filepath.Join(liveDir, "privkey.pem")
	if runErr != nil {
		tail := strings.TrimSpace(string(out))
		if len(tail) > 600 {
			tail = tail[len(tail)-600:]
		}
		return "", "", fmt.Errorf("certbot failed (check DNS points to this server and port 80 is open): %s", tail)
	}
	if _, err := os.Stat(certPath); err != nil {
		return "", "", fmt.Errorf("certbot reported success but %s was not found", certPath)
	}
	return certPath, keyPath, nil
}

func (a *app) certbotRenew(ctx context.Context, domain string) error {
	if !certbotAvailable() {
		return errors.New("certbot is not installed on this server; certificate was not renewed")
	}
	args := []string{"renew", "--cert-name", domain, "--non-interactive"}
	if a.cfg.certbotConfigDir != "" {
		args = append(args, "--config-dir", a.cfg.certbotConfigDir)
	}
	if a.cfg.certbotWorkDir != "" {
		args = append(args, "--work-dir", a.cfg.certbotWorkDir)
	}
	if a.cfg.certbotLogsDir != "" {
		args = append(args, "--logs-dir", a.cfg.certbotLogsDir)
	}
	ctx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "certbot", args...).CombinedOutput()
	if err != nil {
		tail := strings.TrimSpace(string(out))
		if len(tail) > 600 {
			tail = tail[len(tail)-600:]
		}
		return fmt.Errorf("certbot renew failed: %s", tail)
	}
	return nil
}

// refreshSSLStatus re-parses the stored cert file (if any) and updates the
// website record's issuer/expiry/status. Returns the updated site copy.
func (a *app) refreshSSLStatus(site *Website) *Website {
	if site.SSLCertPath == "" {
		return site
	}
	info, err := parseCertFile(site.SSLCertPath)
	if err != nil {
		return site
	}
	status := "active"
	if site.SSLType == "self-signed" {
		status = "self-signed"
	}
	if info.Expired {
		status = "expired"
	}
	updated, err := a.store.updateWebsite(site.ID, func(s *Website) error {
		s.SSLIssuer = info.Issuer
		s.SSLExpiresAt = info.ExpiresAt.UTC().Format(time.RFC3339)
		s.SSLStatus = status
		return nil
	})
	if err != nil {
		return site
	}
	return updated
}

func (a *app) sslView(site *Website) map[string]any {
	site = a.refreshSSLStatus(site)
	daysLeft := -1
	if site.SSLExpiresAt != "" {
		if exp, err := time.Parse(time.RFC3339, site.SSLExpiresAt); err == nil {
			daysLeft = int(time.Until(exp).Hours() / 24)
		}
	}
	return map[string]any{
		"siteId": site.ID, "domain": site.Domain, "owner": site.Owner,
		"status": site.SSLStatus, "type": site.SSLType,
		"issuer": site.SSLIssuer, "expiresAt": site.SSLExpiresAt,
		"daysLeft": daysLeft, "forceHttps": site.ForceHTTPS,
		"certPath": site.SSLCertPath,
	}
}

// regenerateVhost rewrites data/nginx/<domain>.conf and applies it to
// system nginx only when --apply-nginx is set (existing safety pattern).
func (a *app) regenerateVhost(site *Website) (bool, string) {
	docRoot := a.store.docRoot(site)
	vhost := nginxVhostSuspended(site, docRoot,
		site.Status == "suspended" || a.ownerSuspended(site.Owner))
	nginxDir := filepath.Join(a.cfg.dataDir, "nginx")
	os.MkdirAll(nginxDir, 0o755)
	if err := os.WriteFile(filepath.Join(nginxDir, site.Domain+".conf"), []byte(vhost), 0o644); err != nil {
		return false, "could not write vhost: " + err.Error()
	}
	if a.cfg.applyNginx {
		return a.applyNginxVhost(site.Domain, vhost)
	}
	return false, "vhost written to panel data dir only (start with --apply-nginx to apply to system nginx)"
}

// --- HTTP handlers ---

func (a *app) handleSSLStatus(w http.ResponseWriter, r *http.Request) {
	sites := a.visibleWebsites(r)
	views := make([]map[string]any, 0, len(sites))
	for _, s := range sites {
		views = append(views, a.sslView(s))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "certbotInstalled": certbotAvailable(),
		"panelTLS": a.cfg.tlsEnabled, "certificates": views,
		"autoRenewNote": "Let's Encrypt certificates auto-renew via the certbot systemd timer when certbot is installed; use Renew to run it now.",
	})
}

func (a *app) siteFromBody(w http.ResponseWriter, r *http.Request) (*Website, bool) {
	site := a.websiteFor(r, r.PathValue("id"))
	if site == nil {
		writeError(w, http.StatusNotFound, "website not found")
		return nil, false
	}
	return site, true
}

func (a *app) handleSSLIssueLetsEncrypt(w http.ResponseWriter, r *http.Request) {
	site, ok := a.siteFromBody(w, r)
	if !ok {
		return
	}
	var body struct {
		Email string `json:"email"`
	}
	if r.ContentLength > 0 && !decodeJSON(w, r, &body) {
		return
	}
	email := ""
	if strings.TrimSpace(body.Email) != "" {
		var err error
		email, err = validateEmail(body.Email)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	certPath, keyPath, err := a.certbotIssue(r.Context(), site, email)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	updated, err := a.store.updateWebsite(site.ID, func(s *Website) error {
		s.SSLType = "letsencrypt"
		s.SSLCertPath = certPath
		s.SSLKeyPath = keyPath
		s.SSLStatus = "active"
		return nil
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	updated = a.refreshSSLStatus(updated)
	applied, msg := a.regenerateVhost(updated)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "certificate": a.sslView(updated),
		"nginxApplied": applied, "nginxMessage": msg,
		"message": "Let's Encrypt certificate issued for " + site.Domain,
	})
}

func (a *app) handleSSLSelfSigned(w http.ResponseWriter, r *http.Request) {
	site, ok := a.siteFromBody(w, r)
	if !ok {
		return
	}
	dir := filepath.Join(a.cfg.dataDir, "ssl", site.Domain)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	certPEM, keyPEM, err := generateSelfSignedCert(
		[]string{site.Domain, "www." + site.Domain}, nil, 365)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "privkey.pem")
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	updated, err := a.store.updateWebsite(site.ID, func(s *Website) error {
		s.SSLType = "self-signed"
		s.SSLCertPath = certPath
		s.SSLKeyPath = keyPath
		s.SSLStatus = "self-signed"
		return nil
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	updated = a.refreshSSLStatus(updated)
	applied, msg := a.regenerateVhost(updated)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "certificate": a.sslView(updated),
		"nginxApplied": applied, "nginxMessage": msg,
		"message": "Self-signed certificate created for " + site.Domain +
			" — browsers will warn; use Let's Encrypt for public sites.",
	})
}

func (a *app) handleSSLRenew(w http.ResponseWriter, r *http.Request) {
	site, ok := a.siteFromBody(w, r)
	if !ok {
		return
	}
	if site.SSLType != "letsencrypt" {
		writeError(w, http.StatusBadRequest,
			"only Let's Encrypt certificates renew via certbot; this site has: "+emptyOr(site.SSLType, "no certificate"))
		return
	}
	if err := a.certbotRenew(r.Context(), site.Domain); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	updated := a.refreshSSLStatus(site)
	applied, msg := a.regenerateVhost(updated)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "certificate": a.sslView(updated),
		"nginxApplied": applied, "nginxMessage": msg,
		"message": "Renewal checked with certbot for " + site.Domain,
	})
}

func (a *app) handleSSLDelete(w http.ResponseWriter, r *http.Request) {
	site, ok := a.siteFromBody(w, r)
	if !ok {
		return
	}
	// Only delete files the panel itself generated (self-signed in data dir).
	// Let's Encrypt files under /etc/letsencrypt are left to certbot.
	if site.SSLType == "self-signed" && site.SSLCertPath != "" {
		os.Remove(site.SSLCertPath)
		os.Remove(site.SSLKeyPath)
	}
	updated, err := a.store.updateWebsite(site.ID, func(s *Website) error {
		s.SSLType, s.SSLCertPath, s.SSLKeyPath = "", "", ""
		s.SSLIssuer, s.SSLExpiresAt = "", ""
		s.SSLStatus = "not issued"
		s.ForceHTTPS = false
		return nil
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	applied, msg := a.regenerateVhost(updated)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "certificate": a.sslView(updated),
		"nginxApplied": applied, "nginxMessage": msg,
		"message": "Certificate record removed for " + site.Domain,
	})
}

func (a *app) handleSSLForceHTTPS(w http.ResponseWriter, r *http.Request) {
	site, ok := a.siteFromBody(w, r)
	if !ok {
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Enabled && (site.SSLCertPath == "" || site.SSLKeyPath == "") {
		writeError(w, http.StatusBadRequest,
			"cannot force HTTPS: no certificate for "+site.Domain+" yet — issue Let's Encrypt or a self-signed certificate first")
		return
	}
	if body.Enabled {
		if _, err := os.Stat(site.SSLCertPath); err != nil {
			writeError(w, http.StatusBadRequest,
				"cannot force HTTPS: certificate file is missing at "+site.SSLCertPath)
			return
		}
	}
	updated, err := a.store.updateWebsite(site.ID, func(s *Website) error {
		s.ForceHTTPS = body.Enabled
		return nil
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	applied, msg := a.regenerateVhost(updated)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "certificate": a.sslView(updated),
		"nginxApplied": applied, "nginxMessage": msg,
		"message": fmt.Sprintf("Force HTTPS %s for %s", onOff(body.Enabled), site.Domain),
	})
}

func emptyOr(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func onOff(b bool) string {
	if b {
		return "enabled"
	}
	return "disabled"
}

// sameResolvedIPs reports whether two hostnames resolve to a common IP.
func sameResolvedIPs(a, b string) bool {
	ipsA, errA := net.LookupIP(a)
	ipsB, errB := net.LookupIP(b)
	if errA != nil || errB != nil {
		return false
	}
	for _, x := range ipsA {
		for _, y := range ipsB {
			if x.Equal(y) {
				return true
			}
		}
	}
	return false
}
