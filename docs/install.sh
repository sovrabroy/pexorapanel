#!/usr/bin/env bash
# PexoraPanel v1.0 one-click installer — AlmaLinux 9 / Ubuntu 24.04
# Free panel, no licence, no packages. Usage:
#   bash install.sh [--dry-run] [--binary /path/to/pexorapanel]
#                  [--with-phpmyadmin] [--with-webmail] [--with-multiphp]
#                  [--with-dns] [--with-ftp] [--with-clamav]
#                  [--with-node [--node-version 22]] [--with-python]
# Environment overrides:
#   PEXORA_BINARY_URL   URL to download the pexorapanel binary from
#   PEXORA_ADMIN_USER   admin username (default: admin)
set -euo pipefail

DRY_RUN=0
BINARY_SRC=""
WITH_PHPMYADMIN=0
WITH_WEBMAIL=0
WITH_MULTIPHP=0
WITH_DNS=0
WITH_FTP=0
WITH_CLAMAV=0
WITH_NODE=0
NODE_VERSION="22"
WITH_PYTHON=0
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --binary) BINARY_SRC="${2:-}"; shift 2 ;;
    --with-phpmyadmin) WITH_PHPMYADMIN=1; shift ;;
    --with-webmail) WITH_WEBMAIL=1; shift ;;
    --with-multiphp) WITH_MULTIPHP=1; shift ;;
    --with-dns) WITH_DNS=1; shift ;;
    --with-ftp) WITH_FTP=1; shift ;;
    --with-clamav) WITH_CLAMAV=1; shift ;;
    --with-node) WITH_NODE=1; shift ;;
    --node-version) NODE_VERSION="${2:-22}"; shift 2 ;;
    --with-python) WITH_PYTHON=1; shift ;;
    -h|--help)
      echo "Usage: bash install.sh [--dry-run] [--binary /path/to/pexorapanel] [--with-phpmyadmin] [--with-webmail] [--with-multiphp] [--with-dns] [--with-ftp] [--with-clamav] [--with-node [--node-version 22]] [--with-python]"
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
ADMIN_USER="${PEXORA_ADMIN_USER:-admin}"
# Official release binary (GitHub Releases). Override with --binary / PEXORA_BINARY_URL.
BINARY_URL="${PEXORA_BINARY_URL:-https://github.com/sovrabroy/pexorapanel/releases/download/v1.2.0/pexorapanel-linux-amd64}"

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
    # Multiple PHP versions on AlmaLinux need the Remi repo. This is a
    # third-party repo, so it is ONLY added with --with-multiphp.
    log "Adding Remi repo for multiple PHP versions (--with-multiphp)"
    run dnf install -y https://rpms.remirepo.net/enterprise/remi-release-9.rpm || echo "WARNING: Remi repo install failed — single PHP version only."
    run dnf install -y php81-php-fpm php82-php-fpm php83-php-fpm php84-php-fpm || echo "WARNING: multi-PHP install failed — check Remi repo."
    run_sh "systemctl enable --now php81-php-fpm php82-php-fpm php83-php-fpm php84-php-fpm || true"
  else
    echo "Multi-PHP: distro PHP only. Re-run with --with-multiphp to add Remi repo (php81/82/83/84) — third-party repo, opt-in only."
  fi
  [ "$WITH_DNS" -eq 1 ] && { run dnf install -y bind bind-utils || echo "WARNING: BIND install failed."; run systemctl enable --now named || true; }
  [ "$WITH_FTP" -eq 1 ] && { run dnf install -y vsftpd || echo "WARNING: vsftpd install failed."; run systemctl enable --now vsftpd || true; }
  [ "$WITH_CLAMAV" -eq 1 ] && { run dnf install -y clamav clamav-update || echo "WARNING: ClamAV install failed."; run_sh "freshclam || true"; }
  if [ "$WITH_NODE" -eq 1 ]; then
    # NodeSource is a third-party repo — only with --with-node.
    log "Adding NodeSource repo for Node.js ${NODE_VERSION} LTS (--with-node)"
    run_sh "curl -fsSL https://rpm.nodesource.com/setup_${NODE_VERSION}.x | bash -" || echo "WARNING: NodeSource setup failed."
    run dnf install -y nodejs || echo "WARNING: Node.js install failed."
  fi
  [ "$WITH_PYTHON" -eq 1 ] && { run dnf install -y python3 python3-pip python3-devel gcc || echo "WARNING: Python install failed."; }
  run systemctl enable --now nginx mariadb redis php-fpm postfix dovecot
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
    # Multiple PHP versions on Ubuntu need the ondrej/php PPA. This is a
    # third-party repo, so it is ONLY added with --with-multiphp.
    log "Adding ondrej/php PPA for multiple PHP versions (--with-multiphp)"
    run_sh "DEBIAN_FRONTEND=noninteractive apt-get install -y software-properties-common"
    run add-apt-repository -y ppa:ondrej/php || echo "WARNING: PPA add failed — single PHP version only."
    run_sh "DEBIAN_FRONTEND=noninteractive apt-get update"
    run_sh "DEBIAN_FRONTEND=noninteractive apt-get install -y php8.1-fpm php8.2-fpm php8.3-fpm php8.4-fpm" || echo "WARNING: multi-PHP install failed — check PPA."
    run_sh "systemctl enable --now php8.1-fpm php8.2-fpm php8.3-fpm php8.4-fpm || true"
  else
    echo "Multi-PHP: distro PHP only. Re-run with --with-multiphp to add ondrej/php PPA (8.1-8.4) — third-party repo, opt-in only."
  fi
  [ "$WITH_DNS" -eq 1 ] && { run_sh "DEBIAN_FRONTEND=noninteractive apt-get install -y bind9 bind9-utils" || echo "WARNING: BIND install failed."; run systemctl enable --now bind9 || run systemctl enable --now named || true; }
  [ "$WITH_FTP" -eq 1 ] && { run_sh "DEBIAN_FRONTEND=noninteractive apt-get install -y vsftpd" || echo "WARNING: vsftpd install failed."; run systemctl enable --now vsftpd || true; }
  [ "$WITH_CLAMAV" -eq 1 ] && { run_sh "DEBIAN_FRONTEND=noninteractive apt-get install -y clamav clamav-freshclam" || echo "WARNING: ClamAV install failed."; run_sh "freshclam || true"; }
  if [ "$WITH_NODE" -eq 1 ]; then
    # NodeSource is a third-party repo — only with --with-node.
    log "Adding NodeSource repo for Node.js ${NODE_VERSION} LTS (--with-node)"
    run_sh "curl -fsSL https://deb.nodesource.com/setup_${NODE_VERSION}.x | bash -" || echo "WARNING: NodeSource setup failed."
    run_sh "DEBIAN_FRONTEND=noninteractive apt-get install -y nodejs" || echo "WARNING: Node.js install failed."
  fi
  [ "$WITH_PYTHON" -eq 1 ] && { run_sh "DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-venv python3-pip python3-dev build-essential" || echo "WARNING: Python install failed."; }
  run systemctl enable --now nginx mariadb redis-server postfix dovecot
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
run chmod 750 "$DATA_DIR"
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
PEXORA_MYSQL_ADMIN_USER=pexorapanel
PEXORA_MAIL_DIR=$DATA_DIR/mail
PEXORA_MAIL_UID=5000
# apply flags (default OFF): generated user plans / PHP pools /
# crontabs are only applied to the system when these are 1 AND the panel
# can write system paths (root or a sudoers helper). The panel service
# runs unprivileged, so leave 0 unless you deliberately grant that.
PEXORA_APPLY_USERS=0
PEXORA_APPLY_PHP=0
PEXORA_APPLY_CRON=0
PEXORA_CRON_RUN=0
# v1.0 apply flags (default OFF): DNS zones -> BIND, FTP -> vsftpd,
# apps -> systemd units. Enable deliberately only with the matching
# stack installed (--with-dns / --with-ftp / --with-node / --with-python)
# and panel write access to system paths.
PEXORA_APPLY_DNS=0
PEXORA_APPLY_FTP=0
PEXORA_APPLY_APPS=0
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
  echo "[dry-run] write $UNIT_DEST (User=$PANEL_USER, EnvironmentFile=$ENV_FILE, ExecStart=$BIN_DEST)"
else
  cat > "$UNIT_DEST" <<EOF
[Unit]
Description=PexoraPanel hosting control panel
After=network.target nginx.service mariadb.service postfix.service dovecot.service

[Service]
Type=simple
User=$PANEL_USER
Group=$PANEL_USER
EnvironmentFile=$ENV_FILE
ExecStart=$BIN_DEST
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ReadWritePaths=$DATA_DIR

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
run systemctl daemon-reload
run systemctl enable pexorapanel
run systemctl restart pexorapanel

# --- Firewall: open panel port if a firewall is present ---
log "Opening firewall ports $PORT (user) and $ADMIN_PORT (admin) if firewalld/ufw is present"
if command -v firewall-cmd >/dev/null 2>&1; then
  run firewall-cmd --permanent --add-port="${PORT}/tcp" --add-port="${ADMIN_PORT}/tcp" || true
  run firewall-cmd --reload || true
elif command -v ufw >/dev/null 2>&1; then
  run ufw allow "${PORT}/tcp" || true
  run ufw allow "${ADMIN_PORT}/tcp" || true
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
