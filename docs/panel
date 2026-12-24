#!/usr/bin/env bash
# PexoraPanel one-click installer — everything auto-installed — AlmaLinux 9 / Ubuntu 24.04
# Free panel, no licence, no packages. Usage:
#   bash install.sh [--dry-run] [--binary /path/to/pexorapanel] [--minimal]
#   Everything installs automatically: phpMyAdmin, Roundcube webmail,
#   multi-PHP, BIND DNS, vsftpd FTP, ClamAV, Node.js, Python.
#   --minimal skips the extras; --without-<name> skips one extra.
# Environment overrides:
#   PEXORA_BINARY_URL   URL to download the pexorapanel binary from
#   PEXORA_ADMIN_USER   admin username (default: admin)
set -euo pipefail

DRY_RUN=0
BINARY_SRC=""
WITH_PHPMYADMIN=1
WITH_WEBMAIL=1
WITH_MULTIPHP=1
WITH_DNS=1
WITH_FTP=1
WITH_CLAMAV=1
WITH_NODE=1
NODE_VERSION="22"
WITH_PYTHON=1
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --binary) BINARY_SRC="${2:-}"; shift 2 ;;
    --with-phpmyadmin) WITH_PHPMYADMIN=1; shift ;;
    --without-phpmyadmin) WITH_PHPMYADMIN=0; shift ;;
    --with-webmail) WITH_WEBMAIL=1; shift ;;
    --without-webmail) WITH_WEBMAIL=0; shift ;;
    --with-multiphp) WITH_MULTIPHP=1; shift ;;
    --without-multiphp) WITH_MULTIPHP=0; shift ;;
    --with-dns) WITH_DNS=1; shift ;;
    --without-dns) WITH_DNS=0; shift ;;
    --with-ftp) WITH_FTP=1; shift ;;
    --without-ftp) WITH_FTP=0; shift ;;
    --with-clamav) WITH_CLAMAV=1; shift ;;
    --without-clamav) WITH_CLAMAV=0; shift ;;
    --with-node) WITH_NODE=1; shift ;;
    --without-node) WITH_NODE=0; shift ;;
    --node-version) NODE_VERSION="${2:-22}"; shift 2 ;;
    --with-python) WITH_PYTHON=1; shift ;;
    --without-python) WITH_PYTHON=0; shift ;;
    --minimal) WITH_PHPMYADMIN=0; WITH_WEBMAIL=0; WITH_MULTIPHP=0; WITH_DNS=0; WITH_FTP=0; WITH_CLAMAV=0; WITH_NODE=0; WITH_PYTHON=0; shift ;;
    -h|--help)
      echo "Usage: bash install.sh [--dry-run] [--binary /path/to/pexorapanel] [--minimal] [--without-phpmyadmin|webmail|multiphp|dns|ftp|clamav|node|python]  (everything installs by default)"
      exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

PANEL_USER="pexorapanel"
PANEL_HOME="/opt/pexorapanel"
DATA_DIR="/var/lib/pexorapanel"
BIN_DEST="/usr/local/bin/pexorapanel"
UNIT_DEST="/etc/systemd/system/pexorapanel.service"
PORT="2083"
ADMIN_PORT="2087"
TOOLS_PORT="2086"
ADMIN_USER="${PEXORA_ADMIN_USER:-admin}"
# Official release binary (GitHub Releases). Override with --binary / PEXORA_BINARY_URL.
BINARY_URL="${PEXORA_BINARY_URL:-https://github.com/sovrabroy/pexorapanel/releases/download/v1.4.1/pexorapanel-linux-amd64}"

log() { printf '\n==> %s\n' "$*"; }
# run executes a command, or only prints it in --dry-run mode.
run() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] %s\n' "$*"
  else
    printf '+ %s\n' "$*"
    "$@"
  fi
}
# run_sh is for commands needing shell features (pipes, heredocs via files).
run_sh() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] %s\n' "$1"
  else
    printf '+ %s\n' "$1"
    bash -c "$1"
  fi
}

# --- Root check (skipped for --dry-run so anyone can preview) ---
if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: PexoraPanel installer must run as root." >&2
  echo "Try:  sudo bash install.sh" >&2
  echo "Or preview first:  bash install.sh --dry-run" >&2
  exit 1
fi

# --- OS detection ---
OS_ID="unknown"; OS_VERSION=""
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_ID="${ID:-unknown}"
  OS_VERSION="${VERSION_ID:-}"
fi
log "Detected OS: ${OS_ID} ${OS_VERSION}"
case "$OS_ID" in
  almalinux|rocky|rhel|centos) FAMILY="rhel" ;;
  ubuntu|debian) FAMILY="debian" ;;
  *)
    echo "ERROR: unsupported OS '${OS_ID}'. Supported: AlmaLinux 9, Ubuntu 24.04." >&2
    echo "You can still run the binary manually — see README.md." >&2
    exit 1 ;;
esac
if [ "$FAMILY" = "rhel" ] && [ "${OS_VERSION%%.*}" != "9" ]; then
  echo "WARNING: tested on AlmaLinux 9; you have ${OS_ID} ${OS_VERSION}. Continuing." >&2
fi
if [ "$OS_ID" = "ubuntu" ] && [ "$OS_VERSION" != "24.04" ]; then
  echo "WARNING: tested on Ubuntu 24.04; you have Ubuntu ${OS_VERSION}. Continuing." >&2
fi

# --- Install web stack software (idempotent: package managers no-op if present) ---
if [ "$FAMILY" = "rhel" ]; then
  log "Installing nginx, PHP-FPM, MariaDB, Redis, certbot, Postfix, Dovecot, OpenDKIM via dnf"
  run dnf install -y epel-release || true
  # EPEL packages (opendkim needs libmemcached) require the CRB repo on EL9.
  run_sh "/usr/bin/crb enable || dnf config-manager --set-enabled crb || true"
  run dnf install -y nginx php-fpm php-mysqlnd php-gd php-xml php-mbstring \
    mariadb-server redis certbot python3-certbot-nginx curl tar \
    postfix dovecot
  run dnf install -y opendkim || echo "WARNING: OpenDKIM install failed — panel and mail work without DKIM signing."
  if [ "$WITH_PHPMYADMIN" -eq 1 ]; then
    run dnf install -y phpmyadmin || echo "WARNING: phpMyAdmin install failed — panel works without it."
  fi
  if [ "$WITH_WEBMAIL" -eq 1 ]; then
    run dnf install -y roundcubemail || echo "WARNING: Roundcube install failed — panel works without it."
  fi
  if [ "$WITH_MULTIPHP" -eq 1 ]; then
    # Multiple PHP versions on AlmaLinux need the Remi repo (auto).
    log "Adding Remi repo for multiple PHP versions"
    run dnf install -y https://rpms.remirepo.net/enterprise/remi-release-9.rpm || echo "WARNING: Remi repo install failed — single PHP version only."
    run dnf install -y php81-php-fpm php82-php-fpm php83-php-fpm php83-php-cli php83-php-pdo php83-php-sqlite3 php84-php-fpm || echo "WARNING: multi-PHP install failed — check Remi repo."
    run_sh "systemctl enable --now php81-php-fpm php82-php-fpm php83-php-fpm php84-php-fpm || true"
  else
    echo "Multi-PHP skipped (--without-multiphp/--minimal): distro PHP only."
  fi
  [ "$WITH_DNS" -eq 1 ] && { run dnf install -y bind bind-utils || echo "WARNING: BIND install failed."; run systemctl enable --now named || true; }
  [ "$WITH_FTP" -eq 1 ] && { run dnf install -y vsftpd || echo "WARNING: vsftpd install failed."; run systemctl enable --now vsftpd || true; }
  [ "$WITH_CLAMAV" -eq 1 ] && { run dnf install -y clamav clamav-update || echo "WARNING: ClamAV install failed."; run_sh "freshclam || true"; }
  if [ "$WITH_NODE" -eq 1 ]; then
    # NodeSource repo for current Node.js LTS (auto).
    log "Adding NodeSource repo for Node.js ${NODE_VERSION} LTS"
    run_sh "curl -fsSL https://rpm.nodesource.com/setup_${NODE_VERSION}.x | bash -" || echo "WARNING: NodeSource setup failed."
    run dnf install -y nodejs || echo "WARNING: Node.js install failed."
  fi
  [ "$WITH_PYTHON" -eq 1 ] && { run dnf install -y python3 python3-pip python3-devel gcc || echo "WARNING: Python install failed."; }
  run systemctl enable --now nginx mariadb redis php-fpm postfix dovecot opendkim || true
  run_sh "systemctl enable --now clamav-freshclam || true"
  run_sh "mkdir -p /run/php; systemctl enable --now php81-php-fpm php82-php-fpm php83-php-fpm php84-php-fpm 2>/dev/null || true"
else
  log "Installing nginx, PHP-FPM, MariaDB, Redis, certbot, Postfix, Dovecot, OpenDKIM via apt"
  run_sh "DEBIAN_FRONTEND=noninteractive apt-get update"
  run_sh "DEBIAN_FRONTEND=noninteractive apt-get install -y nginx php-fpm php-mysql php-gd php-xml php-mbstring mariadb-server redis-server certbot python3-certbot-nginx curl tar postfix dovecot-core dovecot-imapd dovecot-pop3d opendkim opendkim-tools"
  if [ "$WITH_PHPMYADMIN" -eq 1 ]; then
    run_sh "DEBIAN_FRONTEND=noninteractive apt-get install -y phpmyadmin" || echo "WARNING: phpMyAdmin install failed — panel works without it."
  fi
  if [ "$WITH_WEBMAIL" -eq 1 ]; then
    run_sh "DEBIAN_FRONTEND=noninteractive apt-get install -y roundcube roundcube-mysql" || echo "WARNING: Roundcube install failed — panel works without it."
  fi
  if [ "$WITH_MULTIPHP" -eq 1 ]; then
    # Multiple PHP versions on Ubuntu need the ondrej/php PPA (auto).
    log "Adding ondrej/php PPA for multiple PHP versions"
    run_sh "DEBIAN_FRONTEND=noninteractive apt-get install -y software-properties-common"
    run add-apt-repository -y ppa:ondrej/php || echo "WARNING: PPA add failed — single PHP version only."
    run_sh "DEBIAN_FRONTEND=noninteractive apt-get update"
    run_sh "DEBIAN_FRONTEND=noninteractive apt-get install -y php8.1-fpm php8.2-fpm php8.3-fpm php8.4-fpm" || echo "WARNING: multi-PHP install failed — check PPA."
    run_sh "systemctl enable --now php8.1-fpm php8.2-fpm php8.3-fpm php8.4-fpm || true"
  else
    echo "Multi-PHP skipped (--without-multiphp/--minimal): distro PHP only."
  fi
  [ "$WITH_DNS" -eq 1 ] && { run_sh "DEBIAN_FRONTEND=noninteractive apt-get install -y bind9 bind9-utils" || echo "WARNING: BIND install failed."; run systemctl enable --now bind9 || run systemctl enable --now named || true; }
  [ "$WITH_FTP" -eq 1 ] && { run_sh "DEBIAN_FRONTEND=noninteractive apt-get install -y vsftpd" || echo "WARNING: vsftpd install failed."; run systemctl enable --now vsftpd || true; }
  [ "$WITH_CLAMAV" -eq 1 ] && { run_sh "DEBIAN_FRONTEND=noninteractive apt-get install -y clamav clamav-freshclam" || echo "WARNING: ClamAV install failed."; run_sh "freshclam || true"; }
  if [ "$WITH_NODE" -eq 1 ]; then
    # NodeSource repo for current Node.js LTS (auto).
    log "Adding NodeSource repo for Node.js ${NODE_VERSION} LTS"
    run_sh "curl -fsSL https://deb.nodesource.com/setup_${NODE_VERSION}.x | bash -" || echo "WARNING: NodeSource setup failed."
    run_sh "DEBIAN_FRONTEND=noninteractive apt-get install -y nodejs" || echo "WARNING: Node.js install failed."
  fi
  [ "$WITH_PYTHON" -eq 1 ] && { run_sh "DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-venv python3-pip python3-dev build-essential" || echo "WARNING: Python install failed."; }
  run systemctl enable --now nginx mariadb redis-server postfix dovecot opendkim || true
  run_sh "systemctl enable --now clamav-freshclam || true"
  run_sh "systemctl enable --now php8.3-fpm || systemctl enable --now php-fpm || true"
fi
# NOTE on DKIM signing: OpenDKIM is installed, but wiring it as a Postfix
# milter with the panel-generated keys (data/dkim/*.private) is a manual
# step for now — the panel publishes the DKIM DNS record either way.

# --- Panel user and directories (idempotent) ---
log "Creating panel user and directories"
if id "$PANEL_USER" >/dev/null 2>&1; then
  echo "User $PANEL_USER already exists — keeping it."
else
  run useradd --system --home-dir "$PANEL_HOME" --shell /usr/sbin/nologin "$PANEL_USER" || \
    run useradd --system --home-dir "$PANEL_HOME" --shell /sbin/nologin "$PANEL_USER"
fi
run mkdir -p "$PANEL_HOME" "$DATA_DIR" "$DATA_DIR/websites" "$DATA_DIR/nginx" "$DATA_DIR/backups" "$DATA_DIR/ssl" "$DATA_DIR/mail" "$DATA_DIR/mail-config" "$DATA_DIR/dkim" "$DATA_DIR/users" "$DATA_DIR/cron" "$DATA_DIR/php-fpm" "$DATA_DIR/logs" "$DATA_DIR/dns" "$DATA_DIR/ftp" "$DATA_DIR/quarantine" "$DATA_DIR/migrations" "$DATA_DIR/apps" "$DATA_DIR/systemd"
run chown -R "$PANEL_USER:$PANEL_USER" "$PANEL_HOME" "$DATA_DIR"
run chmod 751 "$DATA_DIR"
# Per-site PHP-FPM sockets live in /run/php; nginx (www-data) must traverse it.
run mkdir -p /run/php
run chmod 755 /run/php

# --- Install binary ---
log "Installing PexoraPanel binary to $BIN_DEST"
if [ -n "$BINARY_SRC" ]; then
  if [ "$DRY_RUN" -eq 0 ] && [ ! -f "$BINARY_SRC" ]; then
    echo "ERROR: --binary file not found: $BINARY_SRC" >&2
    exit 1
  fi
  run install -m 0755 "$BINARY_SRC" "$BIN_DEST.new"
elif [ -f "./pexorapanel" ]; then
  run install -m 0755 "./pexorapanel" "$BIN_DEST.new"
else
  run curl -fsSL -o "$BIN_DEST.new" "$BINARY_URL"
  run chmod 0755 "$BIN_DEST.new"
fi
# Atomic replace: overwriting a running binary fails (text file busy),
# renaming over it works and the service restart below picks up v-new.
run mv -f "$BIN_DEST.new" "$BIN_DEST"

# --- Admin password: generate once, keep in a root-only env file ---
ENV_FILE="$PANEL_HOME/panel.env"
ADMIN_PASSWORD=""
if [ "$DRY_RUN" -eq 1 ]; then
  echo "[dry-run] generate admin password (if $ENV_FILE does not exist) and write it mode 600"
elif [ -f "$ENV_FILE" ]; then
  echo "Existing $ENV_FILE found — keeping current admin password (idempotent re-run)."
else
  ADMIN_PASSWORD="$(head -c 18 /dev/urandom | base64 | tr -d '/+=' | head -c 24)"
  umask 077
  cat > "$ENV_FILE" <<EOF
PEXORA_ADMIN_USER=$ADMIN_USER
PEXORA_ADMIN_PASSWORD=$ADMIN_PASSWORD
PEXORA_DATA_DIR=$DATA_DIR
PEXORA_ADDR=:$PORT
PEXORA_ADMIN_ADDR=:$ADMIN_PORT
PEXORA_TERMINAL=1
PEXORA_TLS_SELF_SIGNED=1
PEXORA_MYSQL_ADMIN_USER=root
PEXORA_MAIL_DIR=$DATA_DIR/mail
PEXORA_MAIL_UID=5000
# Apply flags ON: panel runs as root (WHM-style) and applies user
# accounts, PHP pools, crontabs, DNS, FTP and app units automatically.
PEXORA_APPLY_NGINX=1
PEXORA_APPLY_MAIL=1
PEXORA_APPLY_USERS=1
PEXORA_APPLY_PHP=1
PEXORA_APPLY_CRON=1
PEXORA_CRON_RUN=1

PEXORA_APPLY_DNS=1
PEXORA_APPLY_FTP=1
PEXORA_APPLY_APPS=1
EOF
  chown "$PANEL_USER:$PANEL_USER" "$ENV_FILE"
  chmod 600 "$ENV_FILE"
fi

# --- MariaDB admin for the panel: unix-socket auth, no password anywhere ---
# The panel connects as DB user 'pexorapanel' via socket; MariaDB checks the
# OS user of the same name, so no DB password is stored in any file.
log "Setting up MariaDB socket-auth admin user 'pexorapanel'"
if [ "$DRY_RUN" -eq 1 ]; then
  echo "[dry-run] mariadb -e \"CREATE USER IF NOT EXISTS 'pexorapanel'@'localhost' IDENTIFIED VIA unix_socket; GRANT ALL PRIVILEGES ON *.* TO 'pexorapanel'@'localhost' WITH GRANT OPTION; FLUSH PRIVILEGES;\""
else
  mariadb -e "CREATE USER IF NOT EXISTS 'pexorapanel'@'localhost' IDENTIFIED VIA unix_socket; GRANT ALL PRIVILEGES ON *.* TO 'pexorapanel'@'localhost' WITH GRANT OPTION; FLUSH PRIVILEGES;" \
    || mysql -e "CREATE USER IF NOT EXISTS 'pexorapanel'@'localhost' IDENTIFIED VIA unix_socket; GRANT ALL PRIVILEGES ON *.* TO 'pexorapanel'@'localhost' WITH GRANT OPTION; FLUSH PRIVILEGES;" \
    || echo "WARNING: could not create MariaDB panel user — set PEXORA_MYSQL_ADMIN_USER/PASSWORD in $ENV_FILE manually."
fi

# --- Virtual mail user (uid/gid 5000) owning Maildirs ---
log "Creating virtual mail user vmail (5000)"
if id vmail >/dev/null 2>&1; then
  echo "User vmail already exists — keeping it."
else
  run groupadd -g 5000 vmail || true
  run useradd -u 5000 -g 5000 -d "$DATA_DIR/mail" -s /usr/sbin/nologin vmail || \
    run useradd -u 5000 -g 5000 -d "$DATA_DIR/mail" -s /sbin/nologin vmail || true
fi
run mkdir -p "$DATA_DIR/mail"
run chown -R vmail:vmail "$DATA_DIR/mail" || true

# --- systemd unit ---
log "Writing systemd unit $UNIT_DEST"
if [ "$DRY_RUN" -eq 1 ]; then
  echo "[dry-run] write $UNIT_DEST (User=root, EnvironmentFile=$ENV_FILE, ExecStart=$BIN_DEST)"
else
  cat > "$UNIT_DEST" <<EOF
[Unit]
Description=PexoraPanel hosting control panel
After=network.target nginx.service mariadb.service postfix.service dovecot.service

[Service]
Type=simple
User=root
Group=root
EnvironmentFile=$ENV_FILE
ExecStart=$BIN_DEST
Restart=on-failure
RestartSec=3
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
fi
if [ "$DRY_RUN" -eq 0 ] && [ -f "$ENV_FILE" ] && ! grep -q '^PEXORA_ADMIN_ADDR=' "$ENV_FILE"; then
  echo "PEXORA_ADMIN_ADDR=:$ADMIN_PORT" >> "$ENV_FILE"
fi
if [ "$DRY_RUN" -eq 0 ] && [ -f "$ENV_FILE" ] && ! grep -q '^PEXORA_TERMINAL=' "$ENV_FILE"; then
  echo "PEXORA_TERMINAL=1" >> "$ENV_FILE"
fi
if [ "$DRY_RUN" -eq 0 ] && [ -f "$ENV_FILE" ]; then
  sed -i -e 's/^PEXORA_APPLY_USERS=.*/PEXORA_APPLY_USERS=1/' \
         -e 's/^PEXORA_APPLY_PHP=.*/PEXORA_APPLY_PHP=1/' \
         -e 's/^PEXORA_APPLY_CRON=.*/PEXORA_APPLY_CRON=1/' \
         -e 's/^PEXORA_CRON_RUN=.*/PEXORA_CRON_RUN=1/' \
         -e 's/^PEXORA_APPLY_DNS=.*/PEXORA_APPLY_DNS=1/' \
         -e 's/^PEXORA_APPLY_FTP=.*/PEXORA_APPLY_FTP=1/' \
         -e 's/^PEXORA_APPLY_APPS=.*/PEXORA_APPLY_APPS=1/' \
         -e 's/^PEXORA_MYSQL_ADMIN_USER=.*/PEXORA_MYSQL_ADMIN_USER=root/' "$ENV_FILE"
fi
if [ "$DRY_RUN" -eq 0 ] && [ -f "$ENV_FILE" ]; then
  grep -q '^PEXORA_APPLY_NGINX=' "$ENV_FILE" || echo 'PEXORA_APPLY_NGINX=1' >> "$ENV_FILE"
  grep -q '^PEXORA_APPLY_MAIL=' "$ENV_FILE" || echo 'PEXORA_APPLY_MAIL=1' >> "$ENV_FILE"
fi
run systemctl daemon-reload
run systemctl enable pexorapanel
run systemctl restart pexorapanel

# --- SELinux: allow nginx/PHP-FPM to serve panel docroots (Alma/RHEL) ---
if [ "$DRY_RUN" -eq 0 ] && command -v getenforce >/dev/null 2>&1 && [ "$(getenforce)" != "Disabled" ]; then
  log "Configuring SELinux for website docroots"
  command -v semanage >/dev/null 2>&1 || dnf install -y policycoreutils-python-utils >/dev/null 2>&1 || true
  semanage fcontext -a -t httpd_sys_rw_content_t "$DATA_DIR(/.*)?" 2>/dev/null || \
    semanage fcontext -m -t httpd_sys_rw_content_t "$DATA_DIR(/.*)?" 2>/dev/null || true
  restorecon -R "$DATA_DIR" 2>/dev/null || true
  setsebool -P httpd_can_network_connect 1 2>/dev/null || true
  setsebool -P httpd_can_network_connect_db 1 2>/dev/null || true
  setsebool -P httpd_can_sendmail 1 2>/dev/null || true
fi

# --- Service repair: stale distro php-fpm pool + OpenDKIM config ---
if [ "$DRY_RUN" -eq 0 ]; then
  # Old panel versions wrote pools into distro /etc/php-fpm.d with a
  # www-data user (invalid on Alma) — that breaks php-fpm. Remove them;
  # current pools live in the Remi dirs.
  if [ -d /etc/opt/remi ]; then
    rm -f /etc/php-fpm.d/pexora-*.conf 2>/dev/null || true
  fi
  systemctl restart php-fpm 2>/dev/null || true
  # OpenDKIM needs a valid config + tables + socket dir or it fails.
  if command -v opendkim >/dev/null 2>&1; then
    mkdir -p /etc/opendkim/keys /run/opendkim
    touch /etc/opendkim/KeyTable /etc/opendkim/SigningTable /etc/opendkim/TrustedHosts
    grep -qx '127.0.0.1' /etc/opendkim/TrustedHosts || echo '127.0.0.1' >> /etc/opendkim/TrustedHosts
    grep -qx 'localhost' /etc/opendkim/TrustedHosts || echo 'localhost' >> /etc/opendkim/TrustedHosts
    if [ ! -f /etc/opendkim.conf ] || ! grep -q 'KeyTable' /etc/opendkim.conf || grep -q 'default.private' /etc/opendkim.conf; then
      cat > /etc/opendkim.conf <<'EOF'
Syslog yes
SyslogSuccess yes
UMask 002
UserID opendkim:opendkim
AutoRestart yes
AutoRestartRate 10/1h
Socket inet:8891@localhost
PidFile /run/opendkim/opendkim.pid
Mode sv
Canonicalization relaxed/simple
KeyTable /etc/opendkim/KeyTable
SigningTable refile:/etc/opendkim/SigningTable
ExternalIgnoreList /etc/opendkim/TrustedHosts
InternalHosts /etc/opendkim/TrustedHosts
OversignHeaders From
EOF
    fi
    chown -R opendkim:opendkim /etc/opendkim /run/opendkim 2>/dev/null || true
    chown opendkim:opendkim /etc/opendkim.conf 2>/dev/null || true
    chmod 644 /etc/opendkim.conf /etc/opendkim/KeyTable /etc/opendkim/SigningTable /etc/opendkim/TrustedHosts 2>/dev/null || true
    echo 'd /run/opendkim 0755 opendkim opendkim -' > /etc/tmpfiles.d/opendkim.conf 2>/dev/null || true
    # EPEL service may read /etc/opendkim/opendkim.conf instead
    cp -f /etc/opendkim.conf /etc/opendkim/opendkim.conf 2>/dev/null || true
    chown opendkim:opendkim /etc/opendkim/opendkim.conf 2>/dev/null || true
    chmod 750 /etc/opendkim/keys 2>/dev/null || true
    systemctl enable opendkim 2>/dev/null || true
    systemctl restart opendkim 2>/dev/null || true
  fi
fi

# --- Mail stack wiring: Postfix virtual + Dovecot auth + webmail SSO ---
if [ "$DRY_RUN" -eq 0 ]; then
  log "Wiring Postfix/Dovecot mail stack + webmail auto-login"
  mkdir -p "$DATA_DIR/webmail-tokens" /etc/dovecot /etc/postfix
  chown root:nginx "$DATA_DIR/webmail-tokens" 2>/dev/null || chown root:www-data "$DATA_DIR/webmail-tokens" 2>/dev/null || true
  chmod 770 "$DATA_DIR/webmail-tokens"
  # Dovecot master user for panel->webmail SSO (password never shown).
  if [ ! -f /opt/pexorapanel/webmail-master ]; then
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > /opt/pexorapanel/webmail-master
  fi
  MASTER_PASS="$(cat /opt/pexorapanel/webmail-master)"
  chown root:nginx /opt/pexorapanel/webmail-master 2>/dev/null || chown root:www-data /opt/pexorapanel/webmail-master 2>/dev/null || true
  chmod 640 /opt/pexorapanel/webmail-master
  if command -v doveadm >/dev/null 2>&1; then
    MASTER_HASH="$(doveadm pw -s SHA512-CRYPT -p "$MASTER_PASS")"
    echo "pexoramaster:$MASTER_HASH" > /etc/dovecot/pexora-master
    chmod 600 /etc/dovecot/pexora-master
  fi
  touch /etc/dovecot/pexora-users /etc/postfix/virtual_mailbox_maps \
        /etc/postfix/virtual_alias_maps /etc/postfix/virtual_mailbox_domains
  chmod 600 /etc/dovecot/pexora-users
  cat > /etc/dovecot/conf.d/99-pexora.conf <<EOF
protocols = imap pop3 lmtp
mail_location = maildir:$DATA_DIR/mail/%d/%n/Maildir
mail_uid = 5000
mail_gid = 5000
first_valid_uid = 5000
auth_mechanisms = plain login
auth_master_user_separator = *
passdb {
  driver = passwd-file
  args = scheme=SHA512-CRYPT /etc/dovecot/pexora-users
}
passdb {
  driver = passwd-file
  args = /etc/dovecot/pexora-master
  master = yes
  pass = yes
}
userdb {
  driver = passwd-file
  args = /etc/dovecot/pexora-users
  default_fields = uid=5000 gid=5000 home=$DATA_DIR/mail/%d/%n
}
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
ssl = yes
ssl_cert = <$DATA_DIR/panel-tls/panel.crt
ssl_key = <$DATA_DIR/panel-tls/panel.key
EOF
  mkdir -p "$DATA_DIR/panel-tls"
  if [ ! -f "$DATA_DIR/panel-tls/panel.crt" ]; then
    openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
      -keyout "$DATA_DIR/panel-tls/panel.key" -out "$DATA_DIR/panel-tls/panel.crt" \
      -subj "/CN=pexorapanel" >/dev/null 2>&1 || true
  fi
  if command -v postconf >/dev/null 2>&1; then
    postconf -e "virtual_mailbox_domains = hash:/etc/postfix/virtual_mailbox_domains" \
      "virtual_mailbox_maps = hash:/etc/postfix/virtual_mailbox_maps" \
      "virtual_alias_maps = hash:/etc/postfix/virtual_alias_maps" \
      "virtual_mailbox_base = $DATA_DIR/mail" \
      "virtual_uid_maps = static:5000" "virtual_gid_maps = static:5000" \
      "virtual_transport = lmtp:unix:private/dovecot-lmtp" \
      "smtpd_sasl_type = dovecot" "smtpd_sasl_path = private/auth" \
      "smtpd_sasl_auth_enable = yes" \
      "smtpd_recipient_restrictions = permit_sasl_authenticated, permit_mynetworks, reject_unauth_destination" \
      "milter_default_action = accept" "milter_protocol = 6" \
      "smtpd_milters = inet:localhost:8891" "non_smtpd_milters = inet:localhost:8891" || true
    postmap /etc/postfix/virtual_mailbox_maps /etc/postfix/virtual_alias_maps \
            /etc/postfix/virtual_mailbox_domains 2>/dev/null || true
  fi
  systemctl restart dovecot postfix 2>/dev/null || true
  # Roundcube autologin plugin (one-time panel token -> master login).
  for RC_DIR in /usr/share/roundcubemail /usr/share/roundcube; do
    if [ -d "$RC_DIR/plugins" ]; then
      mkdir -p "$RC_DIR/plugins/pexora_autologin"
      cat > "$RC_DIR/plugins/pexora_autologin/pexora_autologin.php" <<'PHP'
<?php
class pexora_autologin extends rcube_plugin {
  public $task = 'login';
  function init() { $this->add_hook('authenticate', [$this, 'authenticate']); }
  function authenticate($args) {
    $token = rcube_utils::get_input_value('pexora_token', rcube_utils::INPUT_GET);
    if (!$token || !preg_match('/^[a-f0-9]+$/', $token)) return $args;
    $file = '/var/lib/pexorapanel/webmail-tokens/' . $token;
    if (!is_readable($file)) return $args;
    $lines = file($file, FILE_IGNORE_NEW_LINES);
    @unlink($file);
    if (count($lines) < 2 || (int)$lines[1] < time()) return $args;
    $master = trim(@file_get_contents('/opt/pexorapanel/webmail-master'));
    if ($master === '') return $args;
    $args['user'] = trim($lines[0]) . '*pexoramaster';
    $args['pass'] = $master;
    $args['valid'] = true;
    return $args;
  }
}
PHP
      if [ -f "$RC_DIR/config/config.inc.php" ] && ! grep -q pexora_autologin "$RC_DIR/config/config.inc.php"; then
        sed -i "s/\['archive', 'zipdownload'\]/['archive', 'zipdownload', 'pexora_autologin']/" \
          "$RC_DIR/config/config.inc.php" || true
        grep -q pexora_autologin "$RC_DIR/config/config.inc.php" || \
          echo "\$config['plugins'][] = 'pexora_autologin';" >> "$RC_DIR/config/config.inc.php"
      fi
    fi
  done
fi

# --- phpMyAdmin + webmail tools server (https://<ip>:2086) ---
# phpMyAdmin: distro package if present, else official tarball.
if [ "$WITH_PHPMYADMIN" -eq 1 ] && [ ! -d /usr/share/phpmyadmin ] && [ ! -d /usr/share/phpMyAdmin ]; then
  log "Installing phpMyAdmin from official tarball"
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] download phpMyAdmin latest-all-languages tarball to /usr/share/phpmyadmin"
  else
    PMA_TMP="$(mktemp -d)"
    if curl -fsSL -o "$PMA_TMP/pma.tar.gz" \
        "https://www.phpmyadmin.net/downloads/phpMyAdmin-latest-all-languages.tar.gz"; then
      mkdir -p /usr/share/phpmyadmin
      tar -xzf "$PMA_TMP/pma.tar.gz" -C /usr/share/phpmyadmin --strip-components=1
      BLOWFISH="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
      cat > /usr/share/phpmyadmin/config.inc.php <<EOF
<?php
\$cfg['blowfish_secret'] = '$BLOWFISH';
\$cfg['Servers'][1]['auth_type'] = 'cookie';
\$cfg['Servers'][1]['host'] = 'localhost';
\$cfg['Servers'][1]['compress'] = false;
\$cfg['Servers'][1]['AllowNoPassword'] = false;
\$cfg['TempDir'] = '/tmp';
EOF
      mkdir -p /usr/share/phpmyadmin/tmp
      chown -R nginx:nginx /usr/share/phpmyadmin 2>/dev/null || \
        chown -R www-data:www-data /usr/share/phpmyadmin 2>/dev/null || true
      chmod 640 /usr/share/phpmyadmin/config.inc.php
    else
      echo "WARNING: phpMyAdmin download failed — check internet/DNS."
    fi
    rm -rf "$PMA_TMP"
  fi
fi
# Roundcube: distro package if present, else official tarball + SQLite.
if [ "$WITH_WEBMAIL" -eq 1 ] && [ ! -d /usr/share/roundcubemail ] && [ ! -d /usr/share/roundcube ]; then
  log "Installing Roundcube webmail from official tarball"
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] download Roundcube complete tarball to /usr/share/roundcubemail with SQLite config"
  else
    RC_TMP="$(mktemp -d)"
    if curl -fsSL -o "$RC_TMP/rc.tar.gz" \
        "https://github.com/roundcube/roundcubemail/releases/download/1.6.11/roundcubemail-1.6.11-complete.tar.gz"; then
      mkdir -p /usr/share/roundcubemail
      tar -xzf "$RC_TMP/rc.tar.gz" -C /usr/share/roundcubemail --strip-components=1
      mkdir -p "$DATA_DIR/roundcube" /usr/share/roundcubemail/temp /usr/share/roundcubemail/logs
      DES_KEY="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-24)"
      cat > /usr/share/roundcubemail/config/config.inc.php <<EOF
<?php
\$config['db_dsnw'] = 'sqlite:///$DATA_DIR/roundcube/roundcube.db?mode=0640';
\$config['imap_host'] = 'localhost:143';
\$config['smtp_host'] = 'localhost:587';
\$config['support_url'] = '';
\$config['des_key'] = '$DES_KEY';
\$config['plugins'] = ['archive', 'zipdownload'];
\$config['skin'] = 'elastic';
EOF
      chown -R nginx:nginx /usr/share/roundcubemail "$DATA_DIR/roundcube" 2>/dev/null || \
        chown -R www-data:www-data /usr/share/roundcubemail "$DATA_DIR/roundcube" 2>/dev/null || true
      # Initialise SQLite schema if php sqlite is available.
      PHP_BIN="$(command -v php || command -v php83 || ls /opt/remi/php83/root/usr/bin/php 2>/dev/null || echo php)"
      "$PHP_BIN" -r '$db=new PDO("sqlite:'"$DATA_DIR"'/roundcube/roundcube.db"); $db->exec(file_get_contents("/usr/share/roundcubemail/SQL/sqlite.initial.sql"));' 2>/dev/null || true
      chown -R nginx:nginx "$DATA_DIR/roundcube" 2>/dev/null || true
    else
      echo "WARNING: Roundcube download failed — check internet/DNS."
    fi
    rm -rf "$RC_TMP"
  fi
fi
# Roundcube distro config (Alma: /etc/roundcubemail, no config.inc.php by default)
if [ "$DRY_RUN" -eq 0 ] && [ -d /usr/share/roundcubemail ]; then
  mkdir -p "$DATA_DIR/roundcube" /usr/share/roundcubemail/temp /usr/share/roundcubemail/logs
  RC_CONF=""
  if [ -d /etc/roundcubemail ]; then RC_CONF=/etc/roundcubemail/config.inc.php;
  else mkdir -p /usr/share/roundcubemail/config; RC_CONF=/usr/share/roundcubemail/config/config.inc.php; fi
  if [ ! -f "$RC_CONF" ]; then
    DES_KEY="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-24)"
    cat > "$RC_CONF" <<EOF
<?php
\$config['db_dsnw'] = 'sqlite:///$DATA_DIR/roundcube/roundcube.db?mode=0640';
\$config['imap_host'] = 'ssl://localhost:993';
\$config['imap_auth_type'] = 'LOGIN';
\$config['smtp_host'] = 'tls://localhost:587';
\$config['smtp_user'] = '%u';
\$config['smtp_pass'] = '%p';
\$config['support_url'] = '';
\$config['des_key'] = '$DES_KEY';
\$config['plugins'] = ['archive', 'zipdownload', 'pexora_autologin'];
\$config['language'] = 'en_US';
EOF
    if [ ! -f "$DATA_DIR/roundcube/roundcube.db" ]; then
      PHP_BIN="$(command -v php || command -v php83 || ls /opt/remi/php83/root/usr/bin/php 2>/dev/null || echo php)"
      "$PHP_BIN" -r '$db=new PDO("sqlite:'"$DATA_DIR"'/roundcube/roundcube.db"); $db->exec(file_get_contents("/usr/share/roundcubemail/SQL/sqlite.initial.sql"));' 2>/dev/null || true
    fi
  elif ! grep -q pexora_autologin "$RC_CONF"; then
    echo "\$config['plugins'][] = 'pexora_autologin';" >> "$RC_CONF"
  fi
  if [ ! -f "$DATA_DIR/roundcube/roundcube.db" ]; then
    PHP_BIN="$(command -v php || command -v php83 || ls /opt/remi/php83/root/usr/bin/php 2>/dev/null || echo php)"
    "$PHP_BIN" -r '$db=new PDO("sqlite:'"$DATA_DIR"'/roundcube/roundcube.db"); $db->exec(file_get_contents("/usr/share/roundcubemail/SQL/sqlite.initial.sql"));' 2>/dev/null || true
  fi
  chown -R nginx:nginx "$DATA_DIR/roundcube" /usr/share/roundcubemail/temp /usr/share/roundcubemail/logs 2>/dev/null || \
    chown -R www-data:www-data "$DATA_DIR/roundcube" 2>/dev/null || true
fi

# phpMyAdmin distro path case (Alma: /usr/share/phpMyAdmin)
if [ "$DRY_RUN" -eq 0 ] && [ -d /usr/share/phpMyAdmin ] && [ ! -e /usr/share/phpmyadmin ]; then
  ln -s /usr/share/phpMyAdmin /usr/share/phpmyadmin
fi

# Tools nginx vhost: /phpmyadmin and /webmail on port 2086 (HTTPS).
log "Configuring phpMyAdmin/webmail tools server on port $TOOLS_PORT"
if [ "$DRY_RUN" -eq 1 ]; then
  echo "[dry-run] write /etc/nginx/conf.d/pexorapanel-tools.conf (listen $TOOLS_PORT ssl, /phpmyadmin, /webmail) and reload nginx"
else
  mkdir -p "$DATA_DIR/panel-tls"
  if [ ! -f "$DATA_DIR/panel-tls/panel.crt" ]; then
    openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
      -keyout "$DATA_DIR/panel-tls/panel.key" -out "$DATA_DIR/panel-tls/panel.crt" \
      -subj "/CN=pexorapanel" >/dev/null 2>&1 || true
    chmod 600 "$DATA_DIR/panel-tls/panel.key" 2>/dev/null || true
  fi
  PHP_SOCK=""
  for sock in /run/php-fpm/www.sock /var/run/php-fpm/www.sock /run/php/php8.3-fpm.sock /run/php/php-fpm.sock; do
    [ -S "$sock" ] && { PHP_SOCK="$sock"; break; }
  done
  if [ -n "$PHP_SOCK" ]; then FASTCGI_PASS="unix:$PHP_SOCK"; else FASTCGI_PASS="127.0.0.1:9000"; fi
  WEBMAIL_ROOT="/usr/share/roundcubemail"
  [ -d "$WEBMAIL_ROOT" ] || WEBMAIL_ROOT="/usr/share/roundcube"
  cat > /etc/nginx/conf.d/pexorapanel-tools.conf <<EOF
server {
    listen $TOOLS_PORT ssl;
    server_name _;
    ssl_certificate $DATA_DIR/panel-tls/panel.crt;
    ssl_certificate_key $DATA_DIR/panel-tls/panel.key;
    client_max_body_size 64m;
    location /phpmyadmin {
        alias /usr/share/phpmyadmin;
        index index.php;
        location ~ ^/phpmyadmin/(.+\.php)\$ {
            alias /usr/share/phpmyadmin/\$1;
            fastcgi_pass $FASTCGI_PASS;
            fastcgi_index index.php;
            include fastcgi_params;
            fastcgi_param SCRIPT_FILENAME \$request_filename;
        }
        location ~* ^/phpmyadmin/(.+\.(css|js|png|jpg|gif|svg|ico|woff2?))\$ {
            alias /usr/share/phpmyadmin/\$1;
        }
    }
    location /webmail {
        alias $WEBMAIL_ROOT;
        index index.php;
        location ~ ^/webmail/(.+\.php)\$ {
            alias $WEBMAIL_ROOT/\$1;
            fastcgi_pass $FASTCGI_PASS;
            fastcgi_index index.php;
            include fastcgi_params;
            fastcgi_param SCRIPT_FILENAME \$request_filename;
        }
        location ~* ^/webmail/(.+\.(css|js|png|jpg|gif|svg|ico|woff2?))\$ {
            alias $WEBMAIL_ROOT/\$1;
        }
    }
    location / { return 302 /phpmyadmin/; }
}
EOF
  nginx -t >/dev/null 2>&1 && systemctl reload nginx || \
    echo "WARNING: nginx tools vhost failed validation — check /etc/nginx/conf.d/pexorapanel-tools.conf"
fi

# --- Firewall: open panel port if a firewall is present ---
log "Opening firewall ports $PORT (user), $ADMIN_PORT (admin), $TOOLS_PORT (phpMyAdmin/webmail) if firewalld/ufw is present"
if command -v firewall-cmd >/dev/null 2>&1; then
  run firewall-cmd --permanent --add-port="${PORT}/tcp" --add-port="${ADMIN_PORT}/tcp" --add-port="${TOOLS_PORT}/tcp" || true
  run firewall-cmd --reload || true
elif command -v ufw >/dev/null 2>&1; then
  run ufw allow "${PORT}/tcp" || true
  run ufw allow "${ADMIN_PORT}/tcp" || true
  run ufw allow "${TOOLS_PORT}/tcp" || true
else
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] no firewalld/ufw detected on this machine — would open ${PORT}/tcp and ${ADMIN_PORT}/tcp if present"
  else
    echo "No firewalld/ufw found — make sure ports $PORT and $ADMIN_PORT are open in your cloud firewall."
  fi
fi

# --- Done ---
SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
[ -n "$SERVER_IP" ] || SERVER_IP="YOUR-SERVER-IP"
log "PexoraPanel installed"
if [ "$DRY_RUN" -eq 1 ]; then
  echo "[dry-run] No changes were made. Re-run without --dry-run as root to install."
else
  echo "Admin URL : https://${SERVER_IP}:${ADMIN_PORT}  (WHM-style admin panel; self-signed cert — browser will warn)"
  echo "User URL  : https://${SERVER_IP}:${PORT}  (user panel for hosting accounts)"
  echo "phpMyAdmin: https://${SERVER_IP}:${TOOLS_PORT}/phpmyadmin"
  echo "Webmail   : https://${SERVER_IP}:${TOOLS_PORT}/webmail"
  echo "Username  : $ADMIN_USER"
  if [ -n "$ADMIN_PASSWORD" ]; then
    echo "Password  : $ADMIN_PASSWORD"
    echo "Save this password now. It is also stored root-only in $ENV_FILE"
  else
    echo "Password  : unchanged (see $ENV_FILE)"
  fi
  echo
  echo "Panel HTTPS is on with a self-signed certificate. For a trusted cert,"
  echo "point a domain at this server, issue Let's Encrypt in the panel, then set"
  echo "PEXORA_TLS_CERT / PEXORA_TLS_KEY in $ENV_FILE and restart the service."
  echo "Email: add the MX/SPF/DKIM/DMARC records from the panel Email screen at"
  echo "your DNS provider, and ask your host for a PTR record for this IP."
fi
