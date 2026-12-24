# PexoraPanel

A super-premium hosting control panel — cPanel/hPanel structure, clean light
design with an emerald accent — built as **one Go binary** (stdlib only,
frontend embedded, no build step, no database server needed for the panel
itself).

**Free to install and use.** No pricing tiers, and **no hosting packages** —
that is a deliberate product decision. Every account simply gets the panel.
Licence terms are to be announced; until then the source is published for
transparency and the panel is free to install and use.

> Status: **v1.1.0** — WHM-style split: **user panel :2083**, **admin panel (WHM) :2087** (admin accounts sign in only on 2087, users only on 2083; `PEXORA_ADMIN_ADDR=off` restores single-port). v1.0.0 — complete panel: DNS zone editor, cPanel migration,
> malware scanner, staging, FTP, TOTP 2FA, bandwidth accounting, audit
> log, notifications, scheduled backups, and a **one-click App Installer
> for Node.js, Python and Laravel** join multi-user accounts, per-site
> PHP-FPM pools, cron, SSL, MySQL and email. WHM packages included, still
> free. Local-tested release candidate — live test-VPS check is next.

Screenshots: coming after the live test-VPS check — the UI is the approved
light premium panel design (grouped sidebar, tool sections, General
Information + Statistics, dark mode, EN/বাংলা).

## Quick install (fresh VPS)

AlmaLinux 9 or Ubuntu 24.04, as root:

```bash
curl -sSL https://raw.githubusercontent.com/sovrabroy/pexorapanel/main/install.sh | sudo bash
```

> The installer downloads the official binary from GitHub Releases
> (`v1.1.0/pexorapanel-linux-amd64`). With optional extras, pass flags after
> `bash -s --`, e.g.
> `curl -sSL https://raw.githubusercontent.com/sovrabroy/pexorapanel/main/install.sh | sudo bash -s -- --with-node --with-python`.
> Branded mirror: `https://install.pexorahost.com/panel` (GitHub Pages;
> live once the DNS CNAME for `install` points to `sovrabroy.github.io`).
> Preview every step first: download `install.sh` and run
> `bash install.sh --dry-run`. Or use the release bundle: extract it on the
> server and run `sudo bash install.sh --binary ./pexorapanel`.
> Optional extras (all opt-in): `--with-phpmyadmin`, `--with-webmail`
> (Roundcube), `--with-multiphp` (ondrej/php PPA / Remi — third-party
> repo, never silent), `--with-dns` (BIND), `--with-ftp` (vsftpd),
> `--with-clamav`, `--with-node [--node-version 22]` (NodeSource LTS —
> third-party repo, opt-in only), `--with-python` (python3 + venv + pip
> + build tools).

The installer sets up nginx, PHP-FPM, MariaDB, Redis, certbot, Postfix,
Dovecot and OpenDKIM, creates a `pexorapanel` system user plus a MariaDB
admin of the same name using **unix-socket auth (no DB password stored
anywhere)**, a `vmail` user (uid 5000) for Maildirs, installs the binary to
`/usr/local/bin/pexorapanel`, registers a systemd service, opens port
**2083** (user) and **2087** (admin/WHM), generates an admin password, and prints both **https** login URLs.
The panel starts with a self-signed TLS certificate (browser warning) until
you point `PEXORA_TLS_CERT`/`PEXORA_TLS_KEY` at a real one. The installer is
idempotent — re-running keeps your admin password and data.

## Run it locally (try before any server)

```bash
./pexorapanel                      # user http://localhost:2083, admin http://localhost:2087, data in ./data
PEXORA_TLS_SELF_SIGNED=1 ./pexorapanel   # https://localhost:2083 (self-signed)
# or: PEXORA_ADDR=:8080 PEXORA_ADMIN_PASSWORD='...' ./pexorapanel
```

On first run without `PEXORA_ADMIN_PASSWORD`, a password is generated and
printed **once** in the log — save it. Username defaults to `admin`
(`PEXORA_ADMIN_USER` to change, first run only). Plain HTTP mode prints a
clear warning in the logs and on the dashboard.

## Build from source

Requires Go 1.23+; no external modules, so the build works offline once Go
itself is installed.

```bash
go vet ./...
go test ./...
go build -o pexorapanel .
# cross-compile for a Linux VPS:
GOOS=linux GOARCH=amd64 go build -o pexorapanel .
```

## Configuration

| Env var | Default | Meaning |
|---|---|---|
| `PEXORA_ADDR` | `:2083` | User panel listen address (flag: `-addr`) |
| `PEXORA_ADMIN_ADDR` | `:2087` | Admin (WHM) panel listen address; `off` = single combined panel |
| `PEXORA_DATA_DIR` | `./data` | Panel data (flag: `-data-dir`) |
| `PEXORA_ADMIN_USER` | `admin` | Admin username (first run only) |
| `PEXORA_ADMIN_PASSWORD` | generated | Admin password (first run only, PBKDF2-hashed) |
| `PEXORA_TLS` | off | Serve panel over HTTPS (flag: `-tls`) |
| `PEXORA_TLS_CERT` / `PEXORA_TLS_KEY` | — | Real certificate for the panel (implies TLS) |
| `PEXORA_TLS_SELF_SIGNED` | off | Auto-generate a self-signed panel cert in `data/panel-tls/` |
| `PEXORA_COOKIE_SECURE` | on with TLS | `Secure` session cookie |
| `PEXORA_APPLY_NGINX` | off | Copy vhosts to system nginx + reload if `nginx -t` passes (flag: `-apply-nginx`) |
| `PEXORA_NGINX_DIR` | `/etc/nginx/conf.d` | Where applied vhosts go |
| `PEXORA_LETSENCRYPT_DIR` | `/etc/letsencrypt` | Where certbot certificates are read from |
| `PEXORA_CERTBOT_CONFIG_DIR` / `_WORK_DIR` / `_LOGS_DIR` | certbot defaults | Passed through to certbot |
| `PEXORA_MYSQL_BIN` | `mariadb`/`mysql` on PATH | MySQL client binary |
| `PEXORA_MYSQL_ADMIN_USER` | `root` (installer: `pexorapanel`) | DB admin user |
| `PEXORA_MYSQL_ADMIN_PASSWORD` | — | DB admin password (temp 0600 defaults file; prefer socket auth) |
| `PEXORA_MYSQL_HOST` / `PEXORA_MYSQL_PORT` | local socket | TCP connection instead of socket |
| `PEXORA_MYSQL_SOCKET` | client default | Unix socket path |
| `PEXORA_PHPMYADMIN_URL` | auto-detect | phpMyAdmin URL to link |
| `PEXORA_MAIL_DIR` | `data/mail` | Maildir root (`<domain>/<user>/Maildir`) |
| `PEXORA_MAIL_UID` | `5000` | uid/gid written into Dovecot users file |
| `PEXORA_APPLY_MAIL` | off | Copy generated Postfix/Dovecot config to system paths + postmap + reload |
| `PEXORA_POSTFIX_DIR` / `PEXORA_DOVECOT_DIR` | `/etc/postfix`, `/etc/dovecot` | Apply targets |
| `PEXORA_WEBMAIL_URL` | auto-detect | Roundcube/webmail URL to link |
| `PEXORA_TERMINAL` | on | Admin shell terminal (WHM-style, admin port only); set `0` to disable |
| `PEXORA_APPLY_USERS` | off | Create real Linux users for panel accounts (needs root) |
| `PEXORA_APPLY_PHP` | off | Apply per-site PHP-FPM pools to system php-fpm + reload |
| `PEXORA_PHP_FPM_DIR` | auto-detect | System pool dir; may contain `{version}` |
| `PEXORA_APPLY_CRON` | off | Install per-user crontabs via `crontab -u` (needs root) |
| `PEXORA_CRON_RUN` | off | Allow cron "run now" from the panel |
| `PEXORA_USER_HOME_BASE` | `/home` | Home base for applied Linux users |
| `PEXORA_APPLY_DNS` | off | Apply generated zones to BIND (named-checkzone + rndc reload, rollback) |
| `PEXORA_BIND_DIR` | `/etc/bind/zones` | BIND zone apply target |
| `PEXORA_APPLY_FTP` | off | Apply generated FTP users to vsftpd + reload |
| `PEXORA_FTP_DIR` | `/etc/vsftpd` | vsftpd apply target |
| `PEXORA_APPLY_APPS` | off | Manage apps via systemd units instead of panel child processes |
| `PEXORA_NGINX_LOG_DIR` | `/var/log/nginx` | Access logs for bandwidth accounting |
| `PEXORA_MIGRATION_MAX_MB` | `2048` | Max cPanel backup upload / extracted size |
| `PEXORA_UPDATE_MANIFEST_URL` | `https://raw.githubusercontent.com/sovrabroy/pexorapanel/main/version.json` | Version manifest JSON for update check |

## What works (real, tested)

- **Login** — PBKDF2-HMAC-SHA256 hashing, HttpOnly session cookie, CSRF on
  every mutating call, login rate limit.
- **User accounts (v0.3)** — admin creates/suspends/deletes panel users
  (password shown once, disk + bandwidth limits set **directly, no
  packages**; 0 = unlimited). Users log in and see **only their own**
  websites, databases, mailboxes, forwarders, files, backups and cron —
  cross-user access by ID/domain/name returns 404. Suspended users cannot
  log in and their websites serve a suspended page. Pre-v0.3 data migrates
  to admin ownership automatically. A Linux system-user plan is written to
  `data/users/<name>.plan.txt`; the real system user + `/home/<user>`
  is created only with `PEXORA_APPLY_USERS=1` as root. Disk usage is
  computed from real files and enforced on create; bandwidth is counted
  from nginx access logs for the current month when logs exist.
- **Per-site PHP-FPM pools (v0.3)** — every website gets
  `data/php-fpm/<domain>.conf` with its own unix socket
  (`/run/php/pexora-<domain>-php<version>.sock`), pool user = owner's
  Linux user when created (else `www-data`, labelled), `open_basedir`
  locked to the site, per-site error log and PHP settings UI
  (memory/upload/post/execution/display_errors, validated). The nginx
  vhost `fastcgi_pass`es the site's own socket. Applying pools to system
  php-fpm (validate with `php-fpm -t`, rollback on failure, reload) only
  with `PEXORA_APPLY_PHP=1`.
- **Cron manager (v0.3)** — per-user jobs with presets + custom 5-field
  schedules (real parser: lists/ranges/steps/names/@daily, human preview,
  next-run time), WordPress-cron/backup/cache one-click presets, enable
  toggle, optional output email. Generated `data/cron/<user>.crontab`
  files are injection-safe (newlines rejected, MAILTO only via its field)
  and installed via `crontab -u` only with `PEXORA_APPLY_CRON=1` as root
  for a created system user. Run-now (records exit code + output) needs
  `PEXORA_CRON_RUN=1` or the terminal enabled.
- **Panel HTTPS** — real cert via env, or auto self-signed; HTTP mode warns.
- **Dashboard** — real metrics from `/proc` + statfs, General Information +
  Statistics, grouped tool sections.
- **Websites** — add/suspend/activate/delete, PHP 8.1–8.4, document root,
  generated nginx vhost (applied only with `--apply-nginx`).
- **SSL** — Let's Encrypt per website via `certbot certonly --webroot`
  (domain + www), expiry/issuer parsed from the actual certificate, renew
  action, auto-renew via certbot's systemd timer, self-signed generation
  for local/IP use (clearly labelled), **Force HTTPS** toggle that renders
  a 443 ssl vhost with an 80→443 redirect (ACME path stays open). If
  certbot is missing you get an honest error, never a fake "active".
- **Databases** — create/list/delete databases and users, grant/revoke,
  change passwords, connection info; passwords shown **once**. Driven
  through the `mariadb`/`mysql` CLI: SQL on stdin, admin password in a
  temp mode-0600 defaults file, strict identifier validation, no shell.
  phpMyAdmin is linked when installed/configured, and the screen says so
  when it is not. Unreachable MySQL = honest status card.
- **One-click WordPress** — downloads and extracts WordPress; optionally
  auto-creates the database + user and writes `wp-config.php` (with fresh
  salts). If the database step fails you are told exactly that — files
  installed, database not — never a fake full success.
- **Email** — mailboxes (create/suspend/delete with keep/delete-mail
  choice, quota, password change; SHA512-CRYPT via doveadm/openssl,
  honest `{SHA512}` fallback), Maildir creation, forwarders, generated
  Postfix virtual maps + Dovecot users file in `data/mail-config/`
  (applied to the system only with `PEXORA_APPLY_MAIL=1`), **DKIM key
  generation** (private key mode 0600) and copy-ready **MX/SPF/DKIM/DMARC**
  DNS records per domain. Webmail linked when Roundcube is present.
- **File Manager / Backups** — upload/download/rename/delete inside
  `public_html`, tar.gz backup/restore, traversal-safe.
- **Services / Terminal** — live `systemctl` status; terminal off by
  default, allowlisted read-only commands only.
- **DNS Zone Editor (v1.0)** — zones per domain with A/AAAA/CNAME/MX/TXT/
  NS/SRV/CAA/PTR records, per-type validation, CNAME exclusivity, default
  zone (A/www/mail/MX/SPF/DKIM/DMARC — same values as the Email screen,
  one source of truth), BIND zone file with auto-increment serial,
  export/import with per-line errors. Applied to BIND only with
  `PEXORA_APPLY_DNS=1` (named-checkzone, rndc reload, rollback).
- **cPanel Migration (v1.0)** — upload a full backup / cpmove `.tar.gz`
  (streaming, traversal/symlink/zip-bomb protected quarantine), **analyze
  first** (user, domains, docroots, databases, mailboxes, cron, DNS, FTP,
  SSL presence, conflicts), then import into a chosen panel user with a
  per-item ok/skipped/failed report: websites + files, databases + SQL
  dumps (when MySQL is up), mailboxes + mail, cron, DNS zones, FTP.
  Mailbox/FTP passwords cannot migrate — fresh passwords are set and the
  accounts listed for reset. Conflict = skip or rename, never overwrite.
- **Malware Scanner (v1.0)** — heuristic/signature scan of a docroot
  (webshell names, eval+base64 chains, request-driven shell exec, PHP in
  uploads, PHP hidden in images, long base64 blobs), severity + line +
  snippet + advice, optional ClamAV when installed, **quarantine /
  restore / delete** (never auto-delete), scan history, false-positive
  warning in the UI.
- **Apps — one-click Node/Python/Laravel (v1.0)** — create apps per owner
  with runtime + version, template (**Express, Next.js, NestJS, plain
  Node; Flask, Django, FastAPI, plain WSGI; Laravel, plain PHP**),
  domain, conflict-free localhost port, validated start command (no
  shell), env editor (stored mode 0600, masked in UI), start/stop/
  restart, logs tail, generated systemd unit (applied with
  `PEXORA_APPLY_APPS=1`, else panel-managed child process with PID
  tracking), nginx reverse proxy with websocket headers (SSL/force-HTTPS
  compatible), dependency install (npm install + build for Next/Nest,
  per-app Python **venv** + pip, Composer for Laravel — honest failures),
  **zip deploy** (traversal-safe) and **git deploy** (public https clone
  + pull, branch select, no credentials in URL/logs). Runtime detection
  shows installed Node (PATH/nvm/volta), Python and PHP/Composer versions
  honestly.
- **Staging (v1.0)** — clone a site to `staging.<domain>` (files, optional
  WordPress DB clone + wp-config rewrite), push back with backup-first +
  confirmation (production wp-config preserved), delete staging.
- **FTP accounts (v1.0)** — per-user, scoped to a site directory, hashed
  passwords shown once, vsftpd virtual-user config generated, applied
  only with `PEXORA_APPLY_FTP=1`.
- **TOTP 2FA (v1.0)** — authenticator enrollment (otpauth URI + secret
  shown once), verify, 8 one-time recovery codes (hashed, shown once),
  login enforcement, disable requires password + code. RFC 4226 vectors
  in tests.
- **Site tools (v1.0)** — redirects, custom 403/404/500 error pages,
  directory privacy (auth_basic), IP allow/deny blocker — all wired into
  the generated vhost, owner-checked.
- **Bandwidth accounting (v1.0)** — current-month bytes per domain parsed
  from nginx access logs, shown against the user's limit; honest
  no-log state.
- **Audit log + notifications (v1.0)** — who/what/when for logins,
  creates, deletes, suspends, applies, migration, quarantine (secrets
  redacted); bell with SSL-expiring / backup / scan / disk alerts.
- **Scheduled backups (v1.0)** — daily/weekly per website with retention
  pruning, run by the panel scheduler + recorded cron entry.
- **Update check (v1.0)** — configurable version-manifest URL, changelog
  link, honest unreachable state; the binary is **never**
  auto-replaced.
- **UI** — light premium panel design, dark mode, EN | বাংলা, Easy/Pro,
  tool search, mobile layout. No packages anywhere.

## Honest limitations

- **Real Let's Encrypt issuance needs a public domain** whose DNS points
  to the server with port 80 reachable. On a local/IP-only setup use the
  self-signed option (browsers will warn).
- **Email deliverability is more than the panel**: you need the DNS
  records added at your provider, a PTR/rDNS record for the server IP
  (ask your host), and a clean IP reputation. DKIM *signing* needs
  OpenDKIM wired as a Postfix milter with the panel-generated key
  (`data/dkim/*.private`) — the panel generates the key + DNS record;
  the milter wiring is a documented manual step for now.
- **Mail config is generated, not forced**: without `PEXORA_APPLY_MAIL=1`
  nothing under `/etc/postfix` or `/etc/dovecot` is touched, and your
  Postfix/Dovecot main configs must reference the generated maps
  (`virtual_mailbox_maps`, `virtual_alias_maps`, `virtual_mailbox_domains`,
  Dovecot `passdb { driver = passwd-file; args = .../pexora-users }`).
- **Sessions in-memory** (restart = log in again). One admin + panel users;
  no reseller tier yet.
- **Apply flags need privilege**: creating Linux users, installing
  crontabs and reloading php-fpm need root (or a sudoers helper). The
  installer runs the panel unprivileged with apply flags **off**, so on a
  fresh VPS configs are generated first and applied only when you
  deliberately enable them — the UI always says which state you are in.
- **Bandwidth counts nginx access-log bytes** for the current month;
  rotated/compressed logs beyond `.1` and non-nginx traffic are not
  counted. Disk limits are checked at create time, not kernel quotas.
- **App supervision**: without `PEXORA_APPLY_APPS=1` apps are panel child
  processes (panel restart stops them; status is honest). With it,
  systemd units supervise them. npm/pip/composer installs need network
  and the runtime present; failures are reported, never faked.
- **Migration** covers the common cPanel full-backup/cpmove layout;
  exotic layouts may analyze partially — the report says what was found.
  SSL certs in a backup are listed only (issue fresh Let's Encrypt).
- **Database names for panel users are prefixed** `<username>_` (cPanel
  style); pre-v0.3 databases are admin-owned/"unmanaged" until recreated.
- The branded install URL (`install.pexorahost.com`) is served by GitHub
  Pages and goes live once its DNS CNAME points to `sovrabroy.github.io`;
  the raw GitHub one-liner above works regardless.

## Live-check checklist (test VPS — do this before production)

1. Fresh AlmaLinux 9 / Ubuntu 24.04 VPS, DNS A records for a test domain
   (+ `www`, `mail`, `staging`, an app subdomain) pointing at the VPS.
2. `bash install.sh --dry-run --with-multiphp --with-dns --with-ftp
   --with-clamav --with-node --with-python` — read every step.
3. `sudo bash install.sh --binary ./pexorapanel --with-multiphp --with-dns
   --with-ftp --with-clamav --with-node --with-python` — save the printed
   admin password, open `https://<ip>:2087` (admin) — users sign in at `https://<ip>:2083` — enable 2FA.
4. Create a panel user, log in as them, add the test domain; enable
   `PEXORA_APPLY_NGINX=1` (grant write access deliberately) and verify the
   site serves over HTTP, then issue Let's Encrypt + Force HTTPS and
   verify HTTPS + renewal (`certbot renew --dry-run`).
5. WordPress one-click with auto-database; verify wp-admin, PHP version
   switch + pool socket (`PEXORA_APPLY_PHP=1`), file manager, backup +
   restore, scheduled backup.
6. MySQL: create DB/user, grant, phpMyAdmin login.
7. Email: create mailbox, add MX/SPF/DKIM/DMARC at the DNS provider,
   wire OpenDKIM milter, set PTR with the host, send/receive externally,
   check spam score.
8. DNS editor: edit a record, `PEXORA_APPLY_DNS=1`, verify with
   `dig @localhost <domain>`; FTP: `PEXORA_APPLY_FTP=1`, connect with an
   FTP client and upload.
9. Apps: create Express + Flask apps with dependency install, start,
   open their domains, check logs, restart, zip + git deploy, env change;
   then `PEXORA_APPLY_APPS=1` and verify systemd supervision survives a
   panel restart. Laravel with Composer if time allows.
10. Migration: upload a real cPanel backup, compare analyze report with
    the source account, import into a test user, verify site/mail/cron.
11. Scanner on a site with a planted test shell file; quarantine +
    restore. Staging create + push. Cron job that writes a file.
12. Reboot the VPS: panel, nginx, MariaDB, mail, apps come back; check
    audit log + notifications; confirm apply flags are as intended.

## Security notes

- No hardcoded passwords; `data/admin.json`, DKIM private keys, panel TLS
  key, self-signed site keys and the Dovecot users file are mode 0600.
  Panel-user passwords are PBKDF2-hashed in `store.json` (mode 0600),
  shown once, and suspend/reset/delete kills the user's sessions.
- Database/mailbox passwords are shown once and never stored in plain
  text, logged, or put in process argv. SQL runs via stdin; every
  external command runs without a shell with validated arguments.
- Logs are structured JSON with method/path/duration only.
- Run the panel as its own unprivileged user (the installer does);
  `--apply-nginx` / `PEXORA_APPLY_MAIL` need write access to system
  config dirs — grant that deliberately, don't run the panel as root.

## Layout

```
main.go       server, config, routing, TLS, middleware
auth.go       PBKDF2, admin record, sessions, login rate limit
store.go      JSON store (atomic writes), validation, vhost template
metrics.go    real system metrics from /proc + statfs
handlers.go   auth, websites, WordPress, files, backups, services, terminal
ssl.go        Let's Encrypt (certbot), self-signed, force-HTTPS, panel TLS
mysql.go      MariaDB/MySQL via CLI, phpMyAdmin detect, WordPress DB
mail.go       mailboxes, forwarders, DKIM, DNS records, Postfix/Dovecot config
users.go      panel users, ownership isolation, usage/limits, system-user plan/apply
php.go        per-site PHP-FPM pool rendering + apply with rollback
cron.go       cron parser/next-run, crontab generation/apply, run-now
dns.go        DNS zone editor, BIND render/import/apply
migration.go  cPanel backup upload/analyze/import
scanner.go    malware heuristics, ClamAV, quarantine
apps.go       Node/Python/Laravel app installer, processes, deploy
extras.go     staging, FTP, TOTP 2FA, bandwidth, site tools, audit,
              notifications, update check, scheduled backups
v10types.go   v1.0 shared types, audit/notify helpers
files.go      safeJoin, file listing, tar.gz backup/restore
web/          embedded frontend (vanilla JS/CSS, panel design)
install.sh    one-click installer (--dry-run, --with-phpmyadmin/webmail/multiphp/dns/ftp/clamav/node/python)
*_test.go     unit + fake-binary integration tests
```

Made by [PexoraHost](https://pexorahost.com). Free to install and use —
licence terms to be announced. Feedback welcome via GitHub issues.
