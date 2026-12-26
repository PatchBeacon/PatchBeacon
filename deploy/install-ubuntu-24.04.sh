#!/usr/bin/env bash
# Native Ubuntu 24.04 LTS installer. Review before running as root.
set -Eeuo pipefail
umask 027
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset PATCHBEACON_DATABASE_URL PATCHBEACON_CONFIG PYTHONPATH PYTHONHOME VIRTUAL_ENV PIP_TARGET PIP_PREFIX
APP=/opt/patchbeacon
CONF=/etc/patchbeacon
WEB=/var/www/patchbeacon
REPO=https://github.com/PatchBeacon/PatchBeacon.git
SITE=$CONF/apache.conf
MARKER=$CONF/.ubuntu-installer
PORT=""
SCHEME=http
SERVER=""
BIND_ADDRESS=""
LOCAL_ONLY=0
CIDRS=()
CERT=""
KEY=""
IMPORT=1
PAUSE_MONITORING=0
REVISION=""
REUSE_SERVICE_ACCOUNT=0
log(){ printf '\n[PatchBeacon] %s\n' "$*"; }
die(){ printf '\n[PatchBeacon] ERROR: %s\n' "$*" >&2; exit 1; }
trap 'printf "\n[PatchBeacon] Failed at line %s. Inspect the error above. No database is automatically deleted.\n" "$LINENO" >&2' ERR
usage(){
    cat <<'HELP'
Usage: sudo bash install-ubuntu-24.04.sh [options]
  --server-name NAME      Apache ServerName / optional TLS name (default selected IPv4)
  --bind-address IPv4     Optional single private IPv4 listener (plus loopback)
  --local-only            Listen only on loopback; use an SSH tunnel
  --port PORT             Dedicated web port (default HTTP 8080, HTTPS 8443)
  --allow-cidr IPv4/CIDR  Management subnet, repeatable (default: connected private LANs)
  --tls-cert FILE         Enable HTTPS with an existing trusted PEM certificate/full chain
  --tls-key FILE          Matching private key (both options required together)
  --revision SHA          Install a specific reviewed Git commit (fresh install only)
  --reuse-service-account Explicitly reuse a verified, unused local service user/group
  --no-initial-import     Enable timers without explicitly starting feed imports
  --pause-monitoring      Install/update but leave all monitoring timers disabled
  --help                  Show help

Default: HTTP on all IPv4 interfaces (0.0.0.0), with access restricted to connected private networks.
HTTP transmits credentials and tokens unencrypted. Use only a trusted isolated LAN.
HTTPS is enabled only when both TLS files are explicitly supplied.
Re-running repairs the installer-managed deployment without resetting accounts,
changing the checkout revision or replacing application configuration.
Pass the same options on each run. Not an automatic release upgrader.
HELP
}
while (($#)); do
    case "$1" in
      --server-name|--bind-address|--port|--allow-cidr|--tls-cert|--tls-key|--revision)
        (($#>=2)) || die "Missing argument for $1"
        case "$1" in
          --server-name) SERVER=$2;;
          --bind-address) BIND_ADDRESS=$2;;
          --port) PORT=$2;;
          --allow-cidr) CIDRS+=("$2");;
          --tls-cert) CERT=$2;;
          --tls-key) KEY=$2;;
          --revision) REVISION=$2;;
        esac
        shift 2;;
      --local-only) LOCAL_ONLY=1; shift;;
      --reuse-service-account) REUSE_SERVICE_ACCOUNT=1; shift;;
      --no-initial-import) IMPORT=0; shift;;
      --pause-monitoring) PAUSE_MONITORING=1; IMPORT=0; shift;;
      --help|-h) usage; exit 0;;
      *) die "Unknown option: $1";;
    esac
done
[[ $EUID == 0 ]] || die "Run using sudo or as root."
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 && ${VERSION_CODENAME:-} == noble ]] || die "Ubuntu 24.04 LTS is required."
[[ $(ps -p 1 -o comm=) == systemd ]] || die "A booted systemd host is required."
[[ -z $CERT && -z $KEY || -n $CERT && -n $KEY ]] || die "Supply both TLS files."
if [[ -n $CERT ]]; then SCHEME=https; fi
if [[ -z $PORT ]]; then if [[ $SCHEME == https ]]; then PORT=8443; else PORT=8080; fi; fi
[[ $PORT =~ ^[0-9]{1,5}$ ]] || die "Invalid web port."
PORT=$((10#$PORT))
((PORT>=1 && PORT<=65535 && PORT!=8765)) || die "Invalid or reserved web port."
[[ -z $SERVER || $SERVER =~ ^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$ ]] || die "Use a DNS name or IPv4 address."
[[ -z $CERT && -z $KEY || -n $CERT && -n $KEY ]] || die "Supply both TLS files."
[[ -z $REVISION || $REVISION =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] || die "Invalid commit SHA."
exec 9>/run/lock/patchbeacon-install.lock
flock -n 9 || die "Another installer is running."
if [[ ! -f $MARKER ]]; then
    for p in "$APP" "$CONF" "$WEB" "$SITE"; do
        [[ ! -e $p && ! -L $p ]] || die "Existing unmanaged path $p. Use the manual installation guide."
    done
else
    [[ ! -L $MARKER && $(stat -c '%u' "$MARKER") == 0 ]] || die "Untrusted installer marker."
fi
# Ubuntu 24.04 ships PostgreSQL 16. Use PGDG for 18 only if needed.
# Preserve existing APT source configuration, and pin the official key
# fingerprint before allowing the new repository to sign packages.
installed(){ [[ $(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null || true) == installed ]]; }
candidate(){ apt-cache policy "$1" | awk '/Candidate:/ {print $2}'; }
pgdg_setup(){
    if installed postgresql-18 && installed postgresql-client-18; then
        log "PostgreSQL 18 packages already installed; no repository changes."
        return
    fi
    log "Checking PostgreSQL 18 package availability"
    apt-get update
    local server client
    server=$(candidate postgresql-18); client=$(candidate postgresql-client-18)
    if [[ -n $server && $server != "(none)" && -n $client && $client != "(none)" ]]; then
        log "PostgreSQL 18 is available from existing APT sources."
        return
    fi
    local arch key source pin tmp actual
    arch=$(dpkg --print-architecture)
    case "$arch" in amd64|arm64|ppc64el) ;; *) die "Unsupported PGDG architecture: $arch";; esac
    key=/etc/apt/keyrings/patchbeacon-pgdg.asc
    source=/etc/apt/sources.list.d/patchbeacon-pgdg.sources
    pin=/etc/apt/preferences.d/patchbeacon-pgdg
    # Never overwrite an existing administrator-managed PGDG source.
    local existing
    existing=$(grep -Eih '^[[:space:]]*(deb(-src)?[[:space:]]|URIs:).*apt\.postgresql\.org' \
            /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources 2>/dev/null || true)
    if [[ -n $existing ]]; then
        die "Existing PGDG source does not provide PostgreSQL 18; review it manually."
    fi
    for p in "$key" "$source" "$pin"; do
        [[ ! -e $p && ! -L $p ]] || die "Existing PGDG setup file $p; inspect manually."
    done
    local missing_tools=()
    for p in ca-certificates curl gnupg; do
        if ! installed "$p"; then missing_tools+=("$p"); fi
    done
    if (("${#missing_tools[@]}")); then
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing_tools[@]}"
    fi
    log "Adding official PostgreSQL APT repository (noble-pgdg)"
    tmp=$(mktemp -d)
    chmod 0700 "$tmp"
    if ! curl --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --silent --show-error --location \
        --max-time 60 https://www.postgresql.org/media/keys/ACCC4CF8.asc -o "$tmp/key.asc"; then
        rm -rf "$tmp"; die "Unable to download official PostgreSQL key."
    fi
    # Accept exactly one primary key; reject additional primary keys.
    actual=$(gpg --batch --homedir "$tmp" --with-colons --show-keys "$tmp/key.asc" |
        awk -F: '$1=="pub"{n=1; next} $1=="fpr" && n{print $10; n=0}')
    if [[ $actual != B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8 ]]; then
        rm -rf "$tmp"; die "PostgreSQL signing key fingerprint mismatch."
    fi
    install -d -m 0755 /etc/apt/keyrings
    install -m 0644 "$tmp/key.asc" "$key"
    cat >"$source" <<EOF
Types: deb
URIs: https://apt.postgresql.org/pub/repos/apt
Suites: noble-pgdg
Components: main
Architectures: $arch
Signed-By: $key
EOF
    # Prefer Ubuntu versions for unrelated packages. PG18 and its shared
    # client/cluster-management dependencies must be mutually compatible.
    cat >"$pin" <<'EOF'
Package: postgresql-18 postgresql-client-18 postgresql-common postgresql-client-common libpq5 libpq-dev
Pin: release n=noble-pgdg
Pin-Priority: 500

Package: *
Pin: release n=noble-pgdg
Pin-Priority: 100
EOF
    chmod 0644 "$source" "$pin"
    rm -rf "$tmp"
    apt-get update
    server=$(candidate postgresql-18); client=$(candidate postgresql-client-18)
    [[ -n $server && $server != "(none)" && -n $client && $client != "(none)" ]] ||
        die "PostgreSQL 18 unavailable after PGDG setup."
}
pgdg_setup

log "Checking required Ubuntu packages (installed packages are kept)"
packages=(ca-certificates git python3 python3-venv python3-dev build-essential
          postgresql-18 postgresql-client-18 postgresql-common apache2 curl
          openssl gnupg openssh-client rpm libpq-dev libffi-dev pkg-config iproute2)
missing=()
for pkg in "${packages[@]}"; do
    if installed "$pkg"; then
        printf '  [OK]      %s\n' "$pkg"
    else
        printf '  [INSTALL] %s\n' "$pkg"
        missing+=("$pkg")
    fi
done
if (("${#missing[@]}")); then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing[@]}"
fi
python3 -c 'import sys; assert sys.version_info >= (3,11)'
for cmd in git python3 psql pg_lsclusters apache2ctl gpg ssh rpm rpmkeys curl openssl; do
    command -v "$cmd" >/dev/null || die "Required command missing: $cmd"
done
# The listener is wildcard IPv4 by default; address discovery is only used
# for the URL, certificate SANs and the default private-network ACL.
BIND=0.0.0.0
PRIMARY=127.0.0.1
LAN_CIDRS=()
LAN_IPS=()
if ((LOCAL_ONLY)); then
    BIND=127.0.0.1
    (("${#CIDRS[@]}"==0)) && [[ -z $BIND_ADDRESS ]] || die "--local-only conflicts with network options."
else
    selection=$(python3 - "$BIND_ADDRESS" <<'PY'
import ipaddress, json, subprocess, sys
def ip(*args):
    return json.loads(subprocess.check_output(["ip","-j","-4",*args],text=True))
private=[ipaddress.IPv4Network(x) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")]
addresses={}
for interface in ip("addr","show","up","scope","global"):
    for addr in interface.get("addr_info",[]):
        if addr.get("family")!="inet":
            continue
        address=ipaddress.IPv4Address(addr["local"])
        network=ipaddress.IPv4Network(f"{address}/{addr['prefixlen']}",strict=False)
        if any(network.subnet_of(p) for p in private):
            addresses[str(address)]=str(network)
explicit=sys.argv[1]
if explicit and explicit not in addresses:
    raise SystemExit("--bind-address must be an assigned private IPv4 address.")
preferred=None
try:
    routes=ip("route","get","1.1.1.1")
    if routes:
        preferred=routes[0].get("prefsrc")
except subprocess.CalledProcessError:
    pass
primary=explicit or (preferred if preferred in addresses else next(iter(sorted(addresses)), "127.0.0.1"))
print(primary)
for address,network in sorted(addresses.items()):
    print(address,network)
PY
    ) || die "Unable to determine local network settings."
    mapfile -t selection_lines <<<"$selection"
    PRIMARY=${selection_lines[0]}
    for line in "${selection_lines[@]:1}"; do
        read -r address subnet <<<"$line"
        if [[ -z $BIND_ADDRESS || $address == "$BIND_ADDRESS" ]]; then
            LAN_IPS+=("$address")
            LAN_CIDRS+=("$subnet")
        fi
    done
    if [[ -n $BIND_ADDRESS ]]; then BIND=$BIND_ADDRESS; fi
    if (("${#CIDRS[@]}"==0)); then CIDRS=("${LAN_CIDRS[@]}"); fi
    if (("${#CIDRS[@]}"==0)); then
        log "No connected private IPv4 subnet found; only local requests are authorized."
    fi
    log "$SCHEME listener: $BIND; preferred address: $PRIMARY; allowed networks: ${CIDRS[*]}"
fi
if [[ -z $SERVER ]]; then SERVER=$PRIMARY; if [[ $PRIMARY == 127.0.0.1 ]]; then SERVER=localhost; fi; fi

python3 - "$SERVER" "${CIDRS[@]}" <<'PY'
import ipaddress, re, sys
if not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",p) for p in sys.argv[1].split(".")):
    raise SystemExit("Invalid server name")
for cidr in sys.argv[2:]:
    network=ipaddress.IPv4Network(cidr,strict=True)
    if network.prefixlen==0:
        raise SystemExit("Unrestricted management network is not allowed")
PY
if [[ -n $CERT ]]; then
    [[ -f $CERT && -f $KEY && $CERT =~ ^/[A-Za-z0-9_./-]+$ && $KEY =~ ^/[A-Za-z0-9_./-]+$ ]] || die "Use existing absolute TLS paths."
fi
log "Preparing local PostgreSQL 18 (peer authentication; no DB password)"
mapfile -t clusters < <(pg_lsclusters --no-header | awk '$1=="18"{print $2}')
if (("${#clusters[@]}"==0)); then pg_createcluster --locale=C.UTF-8 --encoding=UTF8 18 main --start; clusters=(main); fi
(("${#clusters[@]}"==1)) || die "Multiple PostgreSQL 18 clusters; configure manually."
CLUSTER=${clusters[0]}
[[ $CLUSTER =~ ^[A-Za-z0-9_]+$ ]] || die "Unsupported cluster name."
systemctl enable --now postgresql.service
systemctl start "postgresql@18-$CLUSTER.service"
DBPORT=$(pg_lsclusters --no-header | awk -v c="$CLUSTER" '$1=="18"&&$2==c{print $3}')
[[ $DBPORT =~ ^[0-9]+$ ]] || die "Cannot determine PostgreSQL port."
sql(){ runuser -u postgres -- /usr/lib/postgresql/18/bin/psql -X -w -h /var/run/postgresql -p "$DBPORT" -d postgres -v ON_ERROR_STOP=1 "$@"; }
[[ $(sql -Atc 'SHOW server_version_num') =~ ^18[0-9]{4}$ ]] || die "PostgreSQL 18 required."
# Explicit adoption is limited to an unused, locked local system identity.
# Never modify an existing user's password, shell, group or home.
validate_existing_service_account(){
    local entry group_entry uid gid home shell minimum state members
    group_entry=$(getent -s files group patchbeacon) ||
        die "Existing service group is not local."
    IFS=: read -r _ _ gid members <<<"$group_entry"
    [[ $gid =~ ^[0-9]+$ && $gid != 0 && -z $members ]] ||
        die "Existing service group is privileged or has explicit members."
    if getent passwd patchbeacon >/dev/null; then
        entry=$(getent -s files passwd patchbeacon) ||
            die "Existing service user is not local."
        IFS=: read -r _ _ uid _ _ home shell <<<"$entry"
        minimum=$(awk '$1=="UID_MIN"{print $2; exit}' /etc/login.defs)
        minimum=${minimum:-1000}
        [[ $uid =~ ^[0-9]+$ && $minimum =~ ^[0-9]+$ ]] ||
            die "Cannot validate service UID."
        ((uid>0 && uid<minimum)) || die "Existing service user is not a system account."
        [[ $(id -g patchbeacon) == "$gid" && $(id -G patchbeacon) == "$gid" ]] ||
            die "Existing service user has an unexpected primary or supplementary group."
        case "$shell" in /usr/sbin/nologin|/sbin/nologin|/bin/false|/usr/bin/false) ;; *) die "Existing service user permits login.";; esac
        state=$(passwd -S patchbeacon | awk '{print $2}')
        [[ $state == L ]] || die "Existing service password is not locked."
        if pgrep -u "$uid" >/dev/null || pgrep -U "$uid" >/dev/null; then
            die "Existing service account has running processes; inspect them manually."
        fi
    fi
    # Another account must not share the group used to protect secrets.
    if getent passwd | awk -F: -v gid="$gid" '$4==gid && $1!="patchbeacon"{found=1} END{exit !found}'; then
        die "Existing service group is shared with another account."
    fi
    log "Explicitly reusing verified local service identity; no account changes."
}

if [[ ! -f $MARKER ]]; then
    [[ $(sql -Atc "SELECT count(*) FROM pg_roles WHERE rolname='patchbeacon'") == 0 ]] || die "Existing unmanaged database role."
    [[ $(sql -Atc "SELECT count(*) FROM pg_database WHERE datname='patchbeacon'") == 0 ]] || die "Existing unmanaged database."
    if getent passwd patchbeacon >/dev/null || getent group patchbeacon >/dev/null; then
        ((REUSE_SERVICE_ACCOUNT)) || die "Existing unmanaged service identity. If it is dedicated to PatchBeacon, rerun with --reuse-service-account."
        validate_existing_service_account
    fi
    install -d -m 0750 -o root -g root "$CONF"
    printf 'Ubuntu 24.04 native installer\n' >"$MARKER"
    chmod 0600 "$MARKER"
fi
if ! getent group patchbeacon >/dev/null; then groupadd --system patchbeacon; fi
if ! getent passwd patchbeacon >/dev/null; then
    useradd --system --gid patchbeacon --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin patchbeacon
fi
[[ $(id -u patchbeacon) != 0 && $(id -gn patchbeacon) == patchbeacon ]] || die "Invalid service account."
case "$(getent passwd patchbeacon | cut -d: -f7)" in
    /usr/sbin/nologin|/sbin/nologin|/bin/false|/usr/bin/false) ;;
    *) die "Unexpected service shell.";;
esac
install -d -m 0750 -o root -g patchbeacon "$CONF" "$CONF/ssh" "$CONF/repository-policies" "$CONF/trusted-keys" "$CONF/secrets"
if [[ $(sql -Atc "SELECT count(*) FROM pg_roles WHERE rolname='patchbeacon'") == 0 ]]; then
    sql -c 'CREATE ROLE patchbeacon LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS'
fi
[[ $(sql -Atc "SELECT rolcanlogin AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls) FROM pg_roles WHERE rolname='patchbeacon'") == t ]] || die "Unsafe existing database role."
if [[ $(sql -Atc "SELECT count(*) FROM pg_database WHERE datname='patchbeacon'") == 0 ]]; then
    sql -c "CREATE DATABASE patchbeacon OWNER patchbeacon TEMPLATE template0 ENCODING 'UTF8' LOCALE_PROVIDER libc LC_COLLATE 'C' LC_CTYPE 'C'"
fi
[[ $(sql -Atc "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname='patchbeacon'") == patchbeacon ]] || die "Unexpected database owner."
[[ $(sql -Atc "SELECT pg_encoding_to_char(encoding) FROM pg_database WHERE datname='patchbeacon'") == UTF8 ]] ||
    die "Existing PatchBeacon database is not UTF8. Back up and migrate it manually; no database will be deleted."
runuser -u patchbeacon -- /usr/lib/postgresql/18/bin/psql -X -w -h /var/run/postgresql -p "$DBPORT" -d patchbeacon -Atc 'SELECT current_user' | grep -qx patchbeacon ||
    die "Local peer connection failed. Review PostgreSQL authentication manually."

# Root-owned encryption key, separate from database backups.
credential_key=$CONF/secrets/ssh-password.key
if [[ ! -e $credential_key && ! -L $credential_key ]]; then
    has_column=$(sql -d patchbeacon -Atc "SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='managed_hosts' AND column_name='password_ciphertext')")
    if [[ $has_column == t ]]; then
        [[ $(sql -d patchbeacon -Atc "SELECT EXISTS(SELECT 1 FROM managed_hosts WHERE password_ciphertext IS NOT NULL)") == f ]] ||
            die "SSH password encryption key missing; restore its backup before continuing."
    fi
    tmp_key=$(mktemp "$CONF/secrets/.ssh-password.XXXXXXXX")
    python3 -c 'import secrets,base64; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())' >"$tmp_key"
    chown root:patchbeacon "$tmp_key"; chmod 0640 "$tmp_key"
    mv -T "$tmp_key" "$credential_key"
fi
[[ -f $credential_key && ! -L $credential_key && $(stat -c '%u:%G:%a' "$credential_key") == 0:patchbeacon:640 ]] ||
    die "Unsafe SSH password encryption key; expected root:patchbeacon mode 0640."
log "Installing application source and Python virtual environment"
if [[ ! -d $APP/.git ]]; then
    [[ ! -e $APP ]] || die "Incomplete checkout; inspect $APP manually."
    head=$REVISION
    if [[ -z $head ]]; then head=$(git ls-remote --exit-code "$REPO" refs/heads/main | awk '{print $1}'); fi
    case "${#head}" in 40) fmt=sha1;; 64) fmt=sha256;; *) die "Unsupported Git object format.";; esac
    stage=$(mktemp -d /opt/.patchbeacon-install.XXXXXXXX)
    git -C "$stage" init --object-format="$fmt"
    git -C "$stage" remote add origin "$REPO"
    git -C "$stage" fetch --depth=1 origin "$head"
    git -C "$stage" checkout --detach FETCH_HEAD
    [[ $(git -C "$stage" rev-parse HEAD) == "$head" ]] || die "Checkout verification failed."
    mv -T "$stage" "$APP"
fi
[[ -z $REVISION || $(git -C "$APP" rev-parse HEAD) == "$REVISION" ]] || die "Existing installation has another revision; use manual upgrade guide."
[[ $(git -C "$APP" remote get-url origin) == "$REPO" ]] || die "Unexpected Git origin."
[[ $(stat -c '%u' "$APP") == 0 && ! -L $APP ]] || die "Untrusted application directory."
[[ -z $(git -C "$APP" status --porcelain --untracked-files=no) ]] || die "Tracked application files have local changes."
[[ -f $APP/backend/migrations/versions/0013_password_change.py ]] || die "Checkout predates installer."
chmod 0755 "$APP"
if [[ ! -x $APP/.venv/bin/python ]]; then python3 -m venv "$APP/.venv"; fi
[[ ! -e $CONF/database.env ]] || die "Custom database.env detected; use manual installation."
for unit in patchbeacon-sync.timer patchbeacon-linux-sync.timer patchbeacon-osv-sync.timer patchbeacon-host-scan.timer patchbeacon-notification.timer \
            patchbeacon-web.service patchbeacon-api.service patchbeacon-sync.service patchbeacon-linux-sync.service patchbeacon-osv-sync.service patchbeacon-host-scan.service patchbeacon-notification.service; do
    if systemctl is-active --quiet "$unit"; then systemctl stop "$unit"; fi
done
"$APP/.venv/bin/python" -m pip --disable-pip-version-check --no-cache-dir install "$APP/backend"
"$APP/.venv/bin/python" -m pip check
if [[ ! -f $CONF/config.toml ]]; then
    sed "s|postgresql+psycopg://patchbeacon@localhost:5432/patchbeacon|postgresql+psycopg://patchbeacon@/patchbeacon?host=/var/run/postgresql\\&port=$DBPORT|" \
      "$APP/config/patchbeacon.example.toml" >"$CONF/config.toml"
fi
chown root:patchbeacon "$CONF/config.toml"
chmod 0640 "$CONF/config.toml"
chmod -R a+rX,go-w "$APP/backend" "$APP/.venv"
runuser -u patchbeacon -- env PATCHBEACON_CONFIG="$CONF/config.toml" \
    "$APP/.venv/bin/python" - "$DBPORT" <<'PY'
import sys
from sqlalchemy.engine import make_url
from patchbeacon.config import load_settings
u=make_url(load_settings().database_url)
if (u.drivername!="postgresql+psycopg" or u.username!="patchbeacon" or u.database!="patchbeacon"
    or u.host or u.password or u.query.get("host")!="/var/run/postgresql" or u.query.get("port")!=sys.argv[1]):
    raise SystemExit("Configuration does not target the installer-managed local database")
PY
# Only an actual schema change on a nonempty database needs a migration backup.
head_rev=$("$APP/.venv/bin/python" - "$APP/backend/alembic.ini" <<'PY'
import sys
from alembic.config import Config
from alembic.script import ScriptDirectory
print(ScriptDirectory.from_config(Config(sys.argv[1])).get_current_head())
PY
)
current_rev=""
if [[ $(sql -d patchbeacon -Atc "SELECT to_regclass('public.alembic_version') IS NOT NULL") == t ]]; then
    current_rev=$(sql -d patchbeacon -Atc "SELECT version_num FROM public.alembic_version")
fi
has_tables=$(sql -d patchbeacon -Atc "SELECT EXISTS(SELECT 1 FROM pg_tables WHERE schemaname='public' AND tablename<>'alembic_version')")
if [[ $current_rev != "$head_rev" && $has_tables == t ]]; then
    log "Backing up the database before applying migrations"
    install -d -m 0700 /var/backups/patchbeacon
    # Conservative reserve for the backup itself; do not begin with a nearly full volume.
    free_kib=$(df -Pk /var/backups/patchbeacon | awk 'END {print $4}')
    db_kib=$(sql -d patchbeacon -Atc "SELECT (pg_database_size(current_database())+1023)/1024")
    ((free_kib >= db_kib + 5242880)) || die "Insufficient backup space; provide free space before migration."
    backup=$(mktemp /var/backups/patchbeacon/pre-migration-XXXXXXXX.dump)
    chmod 0600 "$backup"
    if ! runuser -u postgres -- /usr/lib/postgresql/18/bin/pg_dump -w -h /var/run/postgresql -p "$DBPORT" -Fc patchbeacon >"$backup"; then
        rm -f "$backup"; die "Backup failed; migrations not started."
    fi
    log "Database backup: $backup"
else
    log "No migration backup needed (empty database or schema already current)."
fi
(cd "$APP/backend"; runuser -u patchbeacon -- env PATCHBEACON_CONFIG="$CONF/config.toml" "$APP/.venv/bin/alembic" upgrade head)
log "Initializing first web administrator (existing accounts are preserved)"
pending=$(runuser -u patchbeacon -- env PATCHBEACON_CONFIG="$CONF/config.toml" "$APP/.venv/bin/python" - <<'PY'
from sqlalchemy import text
from patchbeacon.config import load_settings
from patchbeacon.database import make_engine
from patchbeacon.api_auth import create_user
engine=make_engine(load_settings().database_url)
try:
    with engine.connect() as conn:
        has_users=conn.execute(text("SELECT EXISTS(SELECT 1 FROM api_users)")).scalar_one()
    if not has_users:
        create_user(engine,"Admin","Administrator","admin",bootstrap=True,must_change_password=True)
    with engine.connect() as conn:
        pending=conn.execute(text("SELECT EXISTS(SELECT 1 FROM api_users WHERE enabled AND must_change_password)")).scalar_one()
    print("yes" if pending else "no")
finally:
    engine.dispose()
PY
)
if ((!LOCAL_ONLY)) && [[ $pending == yes ]]; then
    log "WARNING: the initial administrator password is publicly known. Change it immediately on this trusted LAN."
    # Do not authorize routed or public networks while the default password is active.
    python3 - "${LAN_CIDRS[*]}" "${CIDRS[@]}" <<'PY'
import ipaddress,sys
lans=[ipaddress.IPv4Network(c) for c in sys.argv[1].split()]
if any(not any(ipaddress.IPv4Network(c).subnet_of(lan) for lan in lans) for c in sys.argv[2:]):
    raise SystemExit("Initial password pending: restrict --allow-cidr to connected private LANs, or use --local-only.")
PY
fi
log "Installing systemd services"
for unit in patchbeacon-sync.service patchbeacon-sync.timer patchbeacon-linux-sync.service patchbeacon-osv-sync.service patchbeacon-linux-sync.timer patchbeacon-osv-sync.timer \
            patchbeacon-host-scan.service patchbeacon-host-scan.timer patchbeacon-notification.service patchbeacon-notification.timer patchbeacon-api.service patchbeacon-web.service; do
    install -m 0644 "$APP/deploy/systemd/$unit" "/etc/systemd/system/$unit"
done
install -d -m 0755 /etc/systemd/system/patchbeacon-web.service.d
printf '[Unit]\nWants=network-online.target\nAfter=network-online.target\n' > /etc/systemd/system/patchbeacon-web.service.d/10-network-online.conf
chmod 0644 /etc/systemd/system/patchbeacon-web.service.d/10-network-online.conf
systemctl daemon-reload
systemctl enable --now patchbeacon-api.service
for i in {1..30}; do
    if curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:8765/api/v1/health >/dev/null; then break; fi
    sleep 1
done
curl --noproxy '*' -fsS --max-time 3 http://127.0.0.1:8765/api/v1/health >/dev/null || die "API startup failed. Check journalctl -u patchbeacon-api."

log "Publishing frontend and dedicated Apache $SCHEME site"
install -d -m 0755 -o root -g root "$WEB" "$WEB/assets"
install -m 0644 "$APP/frontend/index.html" "$WEB/index.html"
for f in "$APP"/frontend/assets/*; do
    [[ -f $f && ! -L $f ]] || die "Unexpected frontend asset."
    install -m 0644 "$f" "$WEB/assets/"
done
# TLS is opt-in. Never generate or delete certificates automatically.
if [[ $SCHEME == https ]]; then
    [[ -s $CERT && -s $KEY ]] || die "Incomplete TLS pair."
    openssl x509 -in "$CERT" -noout -checkend 0 >/dev/null || die "TLS certificate expired."
    if python3 -c 'import ipaddress,sys; ipaddress.IPv4Address(sys.argv[1])' "$SERVER" 2>/dev/null; then
        openssl x509 -in "$CERT" -noout -checkip "$SERVER" | grep -q 'does match' || die "TLS name mismatch."
    else
        openssl x509 -in "$CERT" -noout -checkhost "$SERVER" | grep -q 'does match' || die "TLS name mismatch."
    fi
    [[ $(openssl x509 -in "$CERT" -pubkey -noout | sha256sum) == $(openssl pkey -in "$KEY" -pubout | sha256sum) ]] ||
        die "TLS key does not match certificate."
else
    log "WARNING: HTTP is unencrypted. Configure TLS manually before production use."
fi
# A dedicated Apache instance never includes global ports.conf, sites-enabled
# or unrelated enabled modules. In particular it never claims ports 80/443
# unless the administrator explicitly selects them.
if ss -H -ltn "sport = :$PORT" | grep -q .; then die "Web port in use; choose --port."; fi
if [[ -f $SITE ]]; then
    grep -qx '# Managed by PatchBeacon Ubuntu installer' "$SITE" || die "Refusing to overwrite unmanaged Apache configuration."
fi
tmp=$(mktemp "$CONF/.apache.XXXXXXXX")
{
    printf '# Managed by PatchBeacon Ubuntu installer\n'
    cat <<'APACHE'
ServerRoot "/etc/apache2"
DefaultRuntimeDir "/run/patchbeacon-web"
PidFile "/run/patchbeacon-web/apache.pid"
ServerName localhost
User www-data
Group www-data
ErrorLog /var/log/patchbeacon-web/error.log
LogLevel warn
ServerTokens Prod
ServerSignature Off
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule authz_host_module /usr/lib/apache2/modules/mod_authz_host.so
LoadModule dir_module /usr/lib/apache2/modules/mod_dir.so
LoadModule mime_module /usr/lib/apache2/modules/mod_mime.so
LoadModule headers_module /usr/lib/apache2/modules/mod_headers.so
LoadModule proxy_module /usr/lib/apache2/modules/mod_proxy.so
LoadModule proxy_http_module /usr/lib/apache2/modules/mod_proxy_http.so
TypesConfig /etc/mime.types
<Directory />
    AllowOverride None
    Require all denied
</Directory>
APACHE
    if [[ $SCHEME == https ]]; then
        printf '%s\n' 'LoadModule ssl_module /usr/lib/apache2/modules/mod_ssl.so' 'SSLSessionCache none' 'SSLProtocol -all +TLSv1.2 +TLSv1.3'
    fi
    if [[ $BIND == 0.0.0.0 ]]; then
        printf 'Listen 0.0.0.0:%s %s\n<VirtualHost *:%s>\n' "$PORT" "$SCHEME" "$PORT"
    else
        printf 'Listen 127.0.0.1:%s %s\n' "$PORT" "$SCHEME"
        if [[ $BIND != 127.0.0.1 ]]; then
            printf 'Listen %s:%s %s\n<VirtualHost 127.0.0.1:%s %s:%s>\n' "$BIND" "$PORT" "$SCHEME" "$PORT" "$BIND" "$PORT"
        else
            printf '<VirtualHost 127.0.0.1:%s>\n' "$PORT"
        fi
    fi
    printf 'ServerName %s\n' "$SERVER"
    if [[ $SCHEME == https ]]; then
        printf 'SSLEngine on\nSSLCertificateFile "%s"\nSSLCertificateKeyFile "%s"\n' "$CERT" "$KEY"
    fi
    cat "$APP/deploy/apache/patchbeacon-web.example.conf"
    printf '\n<Location "/">\n    <RequireAny>\n        Require local\n'
    for cidr in "${CIDRS[@]}"; do printf '        Require ip %s\n' "$cidr"; done
    printf '    </RequireAny>\n</Location>\n</VirtualHost>\n'
} >"$tmp"
chown root:root "$tmp"; chmod 0600 "$tmp"
old=$(mktemp /run/patchbeacon-apache.XXXXXXXX)
had_site=0
if [[ -f $SITE ]]; then cp "$SITE" "$old"; had_site=1; fi
mv -T "$tmp" "$SITE"
restore_site(){
    if ((had_site)); then install -m 0600 "$old" "$SITE"; else rm -f "$SITE"; fi
    rm -f "$old"
}
install -d -m 0755 /run/patchbeacon-web
install -d -m 0750 -o root -g root /var/log/patchbeacon-web
web_diagnostics(){
    systemctl status patchbeacon-web.service patchbeacon-api.service --no-pager -l >&2 || true
    ss -ltnp "sport = :$PORT" >&2 || true
    journalctl -u patchbeacon-web.service -n 40 --no-pager >&2 || true
    tail -n 40 /var/log/patchbeacon-web/error.log >&2 || true
}
web_failure(){
    web_diagnostics
    systemctl stop patchbeacon-web.service || true
    restore_site
    if ((had_site)); then systemctl start patchbeacon-web.service || true; fi
    die "$1"
}
if ! /usr/sbin/apache2 -f "$SITE" -t; then
    web_failure "Apache configuration invalid; previous config restored."
fi
# Explicit restart ensures the new protocol and port are actually applied.
systemctl enable patchbeacon-web.service
if ! systemctl restart patchbeacon-web.service; then
    web_failure "Dedicated Apache instance failed; previous config restored."
fi
# Loopback is always bound, including wildcard mode. Preserve the requested
# virtual-host name and TLS validation but do not depend on a LAN route for
# the service readiness check. --connect-to also works when SERVER is an IP literal.
curl_args=(--noproxy '*' -fsS --connect-timeout 2 --max-time 5)
probe(){
    local address=$1 path=$2
    curl "${curl_args[@]}" --connect-to "$SERVER:$PORT:$address:$PORT" "$SCHEME://$SERVER:$PORT$path"
}
ready=0
for i in {1..30}; do
    if systemctl is-active --quiet patchbeacon-web.service &&
       probe 127.0.0.1 /api/v1/health >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 1
done
if ((!ready)) || ! page=$(probe 127.0.0.1 /) || [[ $page != *PatchBeacon* ]]; then
    web_failure "Local web health check failed; previous config restored."
fi
log "Local web frontend and API proxy verified ($SCHEME, port $PORT)."
# Check the actual LAN destination separately. A host firewall may prevent
# this test even if Apache is correctly listening. Do not roll back a working
# local service merely because the LAN probe fails.
if [[ $PRIMARY != 127.0.0.1 ]]; then
    if probe "$PRIMARY" /api/v1/health >/dev/null; then
        log "LAN address health check passed: $PRIMARY:$PORT"
    else
        log "WARNING: LAN address health check failed at $PRIMARY:$PORT. Local service remains installed. Check firewall and interface routing."
        ss -ltnp "sport = :$PORT" >&2 || true
        ip -4 addr show >&2 || true
    fi
fi
rm -f "$old"
log "Enabling scheduled monitoring and notification services"
for timer in patchbeacon-sync.timer patchbeacon-linux-sync.timer patchbeacon-osv-sync.timer patchbeacon-host-scan.timer patchbeacon-notification.timer; do
    if ((PAUSE_MONITORING)); then
        systemctl disable --now "$timer"
    else
        systemctl enable --now "$timer"
    fi
done
if ((PAUSE_MONITORING)); then log "Monitoring timers are disabled; enable them after maintenance."; fi
if ((IMPORT)); then
    systemctl start --no-block patchbeacon-sync.service
    systemctl start --no-block patchbeacon-linux-sync.service patchbeacon-osv-sync.service
fi
log "Installation complete"
printf '  URL: %s://%s:%s/\n  Source revision: %s\n  Config: %s/config.toml\n' "$SCHEME" "$SERVER" "$PORT" "$(git -C "$APP" rev-parse HEAD)" "$CONF"
if [[ $pending == yes ]]; then
    printf '  Initial web account: Admin / Administrator\n  Change password at first login. Existing accounts were not reset.\n'
fi
if ((LOCAL_ONLY)); then
    printf '  Local-only web access. From your workstation, use:\n    ssh -L %s:127.0.0.1:%s YOUR_SSH_USER@SERVER\n  Open %s://%s:%s/ using the tunnel (resolve the name locally if needed).\n' "$PORT" "$PORT" "$SCHEME" "$SERVER" "$PORT"
fi
if ((!LOCAL_ONLY)); then
    printf '  Listening on: %s:%s\n  Allowed network(s): %s\n' "$BIND" "$PORT" "${CIDRS[*]}"
fi
if [[ $SCHEME == https ]]; then
    printf '  TLS certificate: %s\n' "$CERT"
    openssl x509 -in "$CERT" -noout -fingerprint -sha256
else
    printf '  HTTP only: credentials and session tokens are unencrypted. Configure TLS manually for production.\n'
fi
printf '  Timers: systemctl list-timers "patchbeacon-*"\n  Logs: journalctl -u patchbeacon-sync -u patchbeacon-linux-sync -u patchbeacon-osv-sync -u patchbeacon-api -u patchbeacon-web\n'
printf '  Register SSH targets and configure repository keys/notification channels separately.\n'
