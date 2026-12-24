package main

// Email: mailboxes + forwarders as panel records, Maildir creation,
// generated Postfix/Dovecot config (applied to system paths only with
// PEXORA_APPLY_MAIL, mirroring --apply-nginx), DKIM key generation and
// copy-ready DNS records. If Postfix/Dovecot are missing, records and
// config still work and the UI says the mail stack is not installed.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// --- Password hashing for Dovecot ---

// hashMailboxPassword returns a Dovecot scheme string. Preference order:
// doveadm (SHA512-CRYPT) -> openssl passwd -6 (SHA512-CRYPT) -> {SHA512}
// fallback, honestly labelled. Password goes via stdin, never argv.
func hashMailboxPassword(ctx context.Context, password string) (hash, scheme string, err error) {
	if len(password) < 8 {
		return "", "", errors.New("mailbox password must be at least 8 characters")
	}
	if path, lookErr := exec.LookPath("doveadm"); lookErr == nil {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		// doveadm pw reads the password twice from stdin with -p omitted;
		// use two lines (new + confirm).
		cmd := exec.CommandContext(ctx, path, "pw", "-s", "SHA512-CRYPT")
		cmd.Stdin = strings.NewReader(password + "\n" + password + "\n")
		var out bytes.Buffer
		cmd.Stdout = &out
		if runErr := cmd.Run(); runErr == nil {
			// Output looks like: {SHA512-CRYPT}$6$...
			line := strings.TrimSpace(out.String())
			if strings.HasPrefix(line, "{") {
				return line, "SHA512-CRYPT (doveadm)", nil
			}
		}
	}
	if path, lookErr := exec.LookPath("openssl"); lookErr == nil {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, "passwd", "-6", "-stdin")
		cmd.Stdin = strings.NewReader(password + "\n")
		var out bytes.Buffer
		cmd.Stdout = &out
		if runErr := cmd.Run(); runErr == nil {
			line := strings.TrimSpace(out.String())
			if strings.HasPrefix(line, "$6$") {
				return "{SHA512-CRYPT}" + line, "SHA512-CRYPT (openssl)", nil
			}
		}
	}
	sum := sha512.Sum512([]byte(password))
	return "{SHA512}" + base64.StdEncoding.EncodeToString(sum[:]),
		"SHA512 (fallback — install dovecot for SHA512-CRYPT)", nil
}

// --- DKIM ---

const dkimSelector = "pexora"

// generateDKIM creates a 2048-bit RSA keypair, stores the private key
// mode 0600 under data/dkim/, and returns the record with the public
// TXT value. Existing keys are reused (regenerating would break DNS).
func (a *app) generateDKIM(domain string) (*DKIMRecord, error) {
	for _, rec := range a.store.snapshot().DKIM {
		if rec.Domain == domain {
			cp := *rec
			return &cp, nil
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(a.cfg.dataDir, "dkim")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	privPath := filepath.Join(dir, domain+"."+dkimSelector+".private")
	privPEM := pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
		return nil, err
	}
	rec := &DKIMRecord{
		Domain:    domain,
		Selector:  dkimSelector,
		PublicTXT: dkimTXTValue(&key.PublicKey),
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	err = a.store.mutate(func(d *storeData) error {
		for _, existing := range d.DKIM {
			if existing.Domain == domain {
				return fmt.Errorf("DKIM key already exists for %s", domain)
			}
		}
		d.DKIM = append(d.DKIM, rec)
		return nil
	})
	if err != nil {
		// Someone raced us; return the stored one.
		for _, existing := range a.store.snapshot().DKIM {
			if existing.Domain == domain {
				cp := *existing
				return &cp, nil
			}
		}
		return nil, err
	}
	return rec, nil
}

// dkimTXTValue formats the DKIM DNS TXT record value for a public key.
func dkimTXTValue(pub *rsa.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
}

// dnsRecords builds copy-ready MX/SPF/DKIM/DMARC records for a domain.
func (a *app) dnsRecords(domain string) ([]map[string]any, error) {
	dkim, err := a.generateDKIM(domain)
	if err != nil {
		return nil, err
	}
	mailHost := "mail." + domain
	records := []map[string]any{
		{"type": "A", "name": "mail", "value": "<your-server-IP>",
			"note": "Point mail." + domain + " at this server's public IP first."},
		{"type": "MX", "name": "@", "value": "10 " + mailHost + ".",
			"note": "Routes incoming mail to this server."},
		{"type": "TXT", "name": "@", "value": "v=spf1 mx a:" + mailHost + " -all",
			"note": "SPF: only this server may send mail for " + domain + "."},
		{"type": "TXT", "name": dkim.Selector + "._domainkey", "value": dkim.PublicTXT,
			"note": "DKIM public key (private key stored on this server, mode 0600). Signing needs OpenDKIM or Postfix milter configured with that key."},
		{"type": "TXT", "name": "_dmarc", "value": "v=DMARC1; p=quarantine; rua=mailto:postmaster@" + domain,
			"note": "DMARC policy. Start with p=none if you want reports only."},
	}
	return records, nil
}

// --- Mail stack detection + config generation ---

func mailStackStatus() map[string]any {
	_, postfixErr := exec.LookPath("postconf")
	_, dovecotErr := exec.LookPath("doveconf")
	_, doveadmErr := exec.LookPath("doveadm")
	return map[string]any{
		"postfixInstalled": postfixErr == nil,
		"dovecotInstalled": dovecotErr == nil || doveadmErr == nil,
	}
}

func (a *app) mailRoot() string {
	if a.cfg.mailDir != "" {
		return a.cfg.mailDir
	}
	return filepath.Join(a.cfg.dataDir, "mail")
}

func (a *app) mailboxDir(address string) string {
	parts := strings.SplitN(address, "@", 2)
	return filepath.Join(a.mailRoot(), parts[1], parts[0])
}

func createMaildir(dir string) error {
	for _, sub := range []string{"cur", "new", "tmp"} {
		if err := os.MkdirAll(filepath.Join(dir, "Maildir", sub), 0o700); err != nil {
			return err
		}
	}
	return nil
}

// regenerateMailConfig writes Postfix/Dovecot maps into
// data/mail-config/ and, only with PEXORA_APPLY_MAIL, copies them to the
// configured system paths + runs postmap/reloads. Returns a message.
func (a *app) regenerateMailConfig() (bool, string) {
	data := a.store.snapshot()
	dir := filepath.Join(a.cfg.dataDir, "mail-config")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return false, "could not create mail-config dir: " + err.Error()
	}
	domains := map[string]bool{}
	var vmailbox, valias, users strings.Builder
	vmailbox.WriteString("# Generated by PexoraPanel v" + version + " — virtual_mailbox_maps\n")
	valias.WriteString("# Generated by PexoraPanel v" + version + " — virtual_alias_maps\n")
	users.WriteString("# Generated by PexoraPanel v" + version + " — Dovecot passwd-file (user:hash:uid:gid::home)\n")
	uid := a.cfg.mailUID
	if uid == "" {
		uid = "5000"
	}
	for _, mb := range data.Mailboxes {
		domains[mb.Domain] = true
		if mb.Status != "active" {
			continue
		}
		home := a.mailboxDir(mb.Address)
		fmt.Fprintf(&vmailbox, "%s %s/%s/Maildir/\n", mb.Address, mb.Domain, strings.SplitN(mb.Address, "@", 2)[0])
		fmt.Fprintf(&users, "%s:%s:%s:%s::%s\n", mb.Address, mb.PasswordHash, uid, uid, home)
	}
	for _, f := range data.Forwarders {
		domains[f.Domain] = true
		fmt.Fprintf(&valias, "%s %s\n", f.Source, f.Dest)
	}
	domainList := make([]string, 0, len(domains))
	for d := range domains {
		domainList = append(domainList, d)
	}
	sort.Strings(domainList)
	var vdomains strings.Builder
	vdomains.WriteString("# Generated by PexoraPanel v" + version + " — virtual_mailbox_domains\n")
	for _, d := range domainList {
		vdomains.WriteString(d + "\n")
	}
	files := map[string]struct {
		content string
		mode    os.FileMode
	}{
		"virtual_mailbox_maps":    {vmailbox.String(), 0o640},
		"virtual_alias_maps":      {valias.String(), 0o640},
		"virtual_mailbox_domains": {vdomains.String(), 0o640},
		"dovecot-users":           {users.String(), 0o600}, // contains password hashes
	}
	for name, f := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(f.content), f.mode); err != nil {
			return false, "could not write " + name + ": " + err.Error()
		}
	}
	if !a.cfg.applyMail {
		return false, "mail config written to panel data dir (data/mail-config) only — set PEXORA_APPLY_MAIL=1 to apply to Postfix/Dovecot"
	}
	// Apply: copy maps to system paths, postmap, reload services.
	targets := map[string]string{
		"virtual_mailbox_maps":    filepath.Join(a.cfg.postfixDir, "virtual_mailbox_maps"),
		"virtual_alias_maps":      filepath.Join(a.cfg.postfixDir, "virtual_alias_maps"),
		"virtual_mailbox_domains": filepath.Join(a.cfg.postfixDir, "virtual_mailbox_domains"),
		"dovecot-users":           filepath.Join(a.cfg.dovecotDir, "pexora-users"),
	}
	for name, dest := range targets {
		content := files[name].content
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return false, "could not create " + filepath.Dir(dest) + ": " + err.Error()
		}
		if err := os.WriteFile(dest, []byte(content), files[name].mode); err != nil {
			return false, "could not write " + dest + ": " + err.Error()
		}
	}
	if postmap, err := exec.LookPath("postmap"); err == nil {
		for _, name := range []string{"virtual_mailbox_maps", "virtual_alias_maps", "virtual_mailbox_domains"} {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			out, err := exec.CommandContext(ctx, postmap, targets[name]).CombinedOutput()
			cancel()
			if err != nil {
				return false, "postmap " + name + " failed: " + strings.TrimSpace(string(out))
			}
		}
	} else {
		return false, "config copied but postmap not found — Postfix not installed?"
	}
	for _, svc := range []string{"postfix", "dovecot"} {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		exec.CommandContext(ctx, "systemctl", "reload", svc).Run() // best effort
		cancel()
	}
	return true, "mail config applied to Postfix/Dovecot and services reloaded"
}

func (a *app) webmailInfo(r *http.Request) map[string]any {
	if a.cfg.webmailURL != "" {
		return map[string]any{"installed": true, "url": a.cfg.webmailURL,
			"note": "configured via PEXORA_WEBMAIL_URL"}
	}
	for _, dir := range []string{"/usr/share/roundcubemail", "/usr/share/roundcube", "/var/lib/roundcube", "/usr/share/webmail"} {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return map[string]any{"installed": true, "url": toolsURL(r, "/webmail"),
				"note": "Roundcube webmail"}
		}
	}
	return map[string]any{"installed": false, "url": "",
		"note": "Webmail (Roundcube) is not installed — re-run the one-click installer to add it automatically"}
}

// --- HTTP handlers ---

func mailboxView(mb *Mailbox) map[string]any {
	// Never expose the password hash via the API.
	return map[string]any{
		"id": mb.ID, "owner": mb.Owner, "address": mb.Address, "domain": mb.Domain,
		"quotaMb": mb.QuotaMB, "status": mb.Status,
		"hashScheme": mb.HashScheme, "createdAt": mb.CreatedAt,
	}
}

func (a *app) handleMailStatus(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	ownerFilter := ""
	if p.isAdmin() {
		ownerFilter = r.URL.Query().Get("owner")
	}
	data := a.store.snapshot()
	mailboxes := make([]map[string]any, 0, len(data.Mailboxes))
	domains := map[string]bool{}
	for _, mb := range data.Mailboxes {
		if !a.owns(p, mb.Owner) || (ownerFilter != "" && mb.Owner != ownerFilter) {
			continue
		}
		mailboxes = append(mailboxes, mailboxView(mb))
		domains[mb.Domain] = true
	}
	forwarders := make([]map[string]any, 0, len(data.Forwarders))
	for _, f := range data.Forwarders {
		if !a.owns(p, f.Owner) || (ownerFilter != "" && f.Owner != ownerFilter) {
			continue
		}
		forwarders = append(forwarders, map[string]any{
			"id": f.ID, "owner": f.Owner, "source": f.Source, "dest": f.Dest, "domain": f.Domain})
		domains[f.Domain] = true
	}
	for _, s := range a.visibleWebsites(r) {
		domains[s.Domain] = true
	}
	domainList := make([]string, 0, len(domains))
	for d := range domains {
		domainList = append(domainList, d)
	}
	sort.Strings(domainList)
	stack := mailStackStatus()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "mailboxes": mailboxes, "forwarders": forwarders,
		"domains": domainList, "stack": stack, "webmail": a.webmailInfo(r),
		"applyMail": a.cfg.applyMail,
		"stackNote": mailStackNote(stack),
	})
}

func mailStackNote(stack map[string]any) string {
	if stack["postfixInstalled"] == true && stack["dovecotInstalled"] == true {
		return "Postfix + Dovecot detected on this server."
	}
	return "Mail stack (Postfix/Dovecot) is not fully installed on this server — mailboxes are saved as records with generated config; install the stack (PexoraPanel installer does) to actually send/receive mail."
}

func (a *app) handleCreateMailbox(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var body struct {
		Address        string `json:"address"`
		Password       string `json:"password"`
		GeneratePasswd bool   `json:"generatePassword"`
		QuotaMB        int    `json:"quotaMb"`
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
	if err := a.checkCountLimit(owner, "email"); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	address, err := validateEmail(body.Address)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	domain := strings.SplitN(address, "@", 2)[1]
	if owner != a.admin.Username {
		// A user (or admin creating for a user) needs the domain hosted
		// by that owner, so mailboxes cannot be created on others' domains.
		ownerPrincipal := principal{Username: owner, Role: "user"}
		if !a.ownsDomain(ownerPrincipal, domain) {
			writeError(w, http.StatusForbidden,
				"domain "+domain+" is not a website of "+owner+" — add the website first")
			return
		}
		if err := a.checkDiskLimit(owner); err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
	}
	password := body.Password
	if body.GeneratePasswd || password == "" {
		password, err = generatePassword()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	hash, scheme, err := hashMailboxPassword(r.Context(), password)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.QuotaMB < 0 {
		writeError(w, http.StatusBadRequest, "quota cannot be negative")
		return
	}
	id, err := randomToken(8)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	mb := &Mailbox{
		ID: id, Owner: owner, Address: address, Domain: domain,
		PasswordHash: hash, HashScheme: scheme,
		QuotaMB: body.QuotaMB, Status: "active",
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	err = a.store.mutate(func(d *storeData) error {
		for _, existing := range d.Mailboxes {
			if existing.Address == address {
				return fmt.Errorf("mailbox %s already exists", address)
			}
		}
		d.Mailboxes = append(d.Mailboxes, mb)
		return nil
	})
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err := createMaildir(a.mailboxDir(address)); err != nil {
		writeError(w, http.StatusInternalServerError,
			"mailbox record saved but Maildir creation failed: "+err.Error())
		return
	}
	applied, msg := a.regenerateMailConfig()
	resp := map[string]any{
		"ok": true, "mailbox": mailboxView(mb),
		"configApplied": applied, "configMessage": msg,
		"message": "Mailbox " + address + " created",
	}
	if body.GeneratePasswd || body.Password == "" {
		resp["password"] = password // shown once
		resp["message"] = "Mailbox created — save the password now, it will not be shown again"
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (a *app) mailboxFor(r *http.Request, id string) *Mailbox {
	p := a.principal(r)
	for _, mb := range a.store.snapshot().Mailboxes {
		if mb.ID == id && a.owns(p, mb.Owner) {
			return mb
		}
	}
	return nil
}

func (a *app) handleUpdateMailbox(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if a.mailboxFor(r, id) == nil {
		writeError(w, http.StatusNotFound, "mailbox not found")
		return
	}
	var body struct {
		Status         *string `json:"status"`
		QuotaMB        *int    `json:"quotaMb"`
		Password       string  `json:"password"`
		GeneratePasswd bool    `json:"generatePassword"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	var newHash, newScheme, shownPassword string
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
		var err error
		newHash, newScheme, err = hashMailboxPassword(r.Context(), password)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	var updated *Mailbox
	err := a.store.mutate(func(d *storeData) error {
		for _, mb := range d.Mailboxes {
			if mb.ID == id {
				if body.Status != nil {
					if *body.Status != "active" && *body.Status != "suspended" {
						return errors.New("status must be active or suspended")
					}
					mb.Status = *body.Status
				}
				if body.QuotaMB != nil {
					if *body.QuotaMB < 0 {
						return errors.New("quota cannot be negative")
					}
					mb.QuotaMB = *body.QuotaMB
				}
				if newHash != "" {
					mb.PasswordHash = newHash
					mb.HashScheme = newScheme
				}
				cp := *mb
				updated = &cp
				return nil
			}
		}
		return errors.New("mailbox not found")
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	applied, msg := a.regenerateMailConfig()
	resp := map[string]any{"ok": true, "mailbox": mailboxView(updated),
		"configApplied": applied, "configMessage": msg}
	if shownPassword != "" {
		resp["password"] = shownPassword
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *app) handleDeleteMailbox(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if a.mailboxFor(r, id) == nil {
		writeError(w, http.StatusNotFound, "mailbox not found")
		return
	}
	var removed *Mailbox
	err := a.store.mutate(func(d *storeData) error {
		for i, mb := range d.Mailboxes {
			if mb.ID == id {
				removed = mb
				d.Mailboxes = append(d.Mailboxes[:i], d.Mailboxes[i+1:]...)
				return nil
			}
		}
		return errors.New("mailbox not found")
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	deletedMail := false
	if r.URL.Query().Get("deleteMail") == "true" {
		if err := os.RemoveAll(a.mailboxDir(removed.Address)); err == nil {
			deletedMail = true
		}
	}
	applied, msg := a.regenerateMailConfig()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "deleted": removed.Address, "mailDeleted": deletedMail,
		"configApplied": applied, "configMessage": msg,
	})
}

func (a *app) handleCreateForwarder(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	var body struct {
		Source string `json:"source"`
		Dest   string `json:"dest"`
		Owner  string `json:"owner"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	owner, err := a.resolveOwner(p, body.Owner)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	source, err := validateEmail(body.Source)
	if err != nil {
		writeError(w, http.StatusBadRequest, "source: "+err.Error())
		return
	}
	dest, err := validateEmail(body.Dest)
	if err != nil {
		writeError(w, http.StatusBadRequest, "destination: "+err.Error())
		return
	}
	if source == dest {
		writeError(w, http.StatusBadRequest, "source and destination are the same")
		return
	}
	if owner != a.admin.Username &&
		!a.ownsDomain(principal{Username: owner, Role: "user"}, strings.SplitN(source, "@", 2)[1]) {
		writeError(w, http.StatusForbidden,
			"source domain is not a website of "+owner+" — add the website first")
		return
	}
	id, err := randomToken(8)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	fwd := &Forwarder{
		ID: id, Owner: owner, Source: source, Dest: dest,
		Domain:    strings.SplitN(source, "@", 2)[1],
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	err = a.store.mutate(func(d *storeData) error {
		for _, existing := range d.Forwarders {
			if existing.Source == source && existing.Dest == dest {
				return fmt.Errorf("forwarder %s -> %s already exists", source, dest)
			}
		}
		d.Forwarders = append(d.Forwarders, fwd)
		return nil
	})
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	applied, msg := a.regenerateMailConfig()
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok": true, "forwarder": fwd,
		"configApplied": applied, "configMessage": msg,
		"message": "Forwarder created: " + source + " -> " + dest,
	})
}

func (a *app) handleDeleteForwarder(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p := a.principal(r)
	found := false
	for _, f := range a.store.snapshot().Forwarders {
		if f.ID == id && a.owns(p, f.Owner) {
			found = true
		}
	}
	if !found {
		writeError(w, http.StatusNotFound, "forwarder not found")
		return
	}
	err := a.store.mutate(func(d *storeData) error {
		for i, f := range d.Forwarders {
			if f.ID == id {
				d.Forwarders = append(d.Forwarders[:i], d.Forwarders[i+1:]...)
				return nil
			}
		}
		return errors.New("forwarder not found")
	})
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	applied, msg := a.regenerateMailConfig()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "configApplied": applied, "configMessage": msg,
		"message": "Forwarder deleted",
	})
}

func (a *app) handleDNSRecords(w http.ResponseWriter, r *http.Request) {
	domain, err := validateDomain(r.URL.Query().Get("domain"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !a.ownsDomain(a.principal(r), domain) {
		writeError(w, http.StatusNotFound, "domain not found")
		return
	}
	records, err := a.dnsRecords(domain)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "domain": domain, "records": records,
		"guidance": "Add these records at your DNS provider (where the domain's nameservers point). DNS changes can take minutes to hours. Email deliverability also needs a PTR/rDNS record for the server IP and a clean IP reputation — the panel cannot set those for you.",
	})
}

// handleWebmailSSO: cPanel-style auto-login. Panel writes a one-time
// token (60s) that the Roundcube pexora_autologin plugin exchanges for a
// Dovecot master-user login. Mailbox password is never changed/shown.
func (a *app) handleWebmailSSO(w http.ResponseWriter, r *http.Request) {
	p := a.principal(r)
	id := r.PathValue("id")
	var mb *Mailbox
	for _, m := range a.store.snapshot().Mailboxes {
		if m.ID == id && a.owns(p, m.Owner) {
			mb = m
		}
	}
	if mb == nil {
		writeError(w, http.StatusNotFound, "mailbox not found")
		return
	}
	if mb.Status != "active" {
		writeError(w, http.StatusForbidden, "mailbox is suspended")
		return
	}
	token, err := randomToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	dir := filepath.Join(a.cfg.dataDir, "webmail-tokens")
	if err := os.MkdirAll(dir, 0o770); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	content := mb.Address + "\n" + fmt.Sprint(time.Now().Add(60*time.Second).Unix()) + "\n"
	if err := os.WriteFile(filepath.Join(dir, token), []byte(content), 0o640); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.audit(p.Username, p.Role, "webmail.sso", mb.Address, "", clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true,
		"url": toolsURL(r, "/webmail/?_task=login&_action=login&pexora_token="+token)})
}
