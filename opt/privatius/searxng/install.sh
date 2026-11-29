#!/bin/bash
# =============================================================================
# opt/privatius/searxng/install.sh — SearXNG als lokales Suchbackend des web-gateway (vorbereitet, nicht aktiv)
# 2026-11-25 (Übernahme aus Vergleich, docs/13-vergleich.md Abschnitt 2)
# Ziel: als root auf privatius-aicore, aus einem Checkout von hermes-gateways heraus. Idempotent.
#
#   sudo bash opt/privatius/searxng/install.sh                       installieren/aktualisieren, NICHTS starten
#   sudo bash opt/privatius/searxng/install.sh --contact mailto:…    dazu Kontakt für Wikipedia/Wikidata
#   sudo bash opt/privatius/searxng/install.sh --start               zusätzlich aktivieren + Test über den Socket
#
# --contact: Wikimedia verlangt einen Kontakt im User-Agent; SearXNG lädt Wikipedia/Wikidata nur damit.
#   Ohne --contact bleibt ein früher gesetzter Kontakt erhalten; gab es nie einen, sind beide Maschinen aus.
#   Der Kontakt geht an Wikimedia (User-Agent) — keine private Adresse eintragen, wenn das stört.
#
# Schritte:
#   1  Prüfungen: root, git, python3.12, Gruppe webgw, Benutzer searxng (systemd-sysusers, angelegt mit fix-b6)
#   2  Quellcode aus dem offiziellen Repo, fester Commit, nach /opt/privatius/searxng/src (root, nur lesbar)
#   3  venv /opt/privatius/searxng/venv: pip --require-hashes --only-binary=:all: aus requirements.lock
#   4  /etc/privatius/searxng/settings.yml aus der Vorlage (secret_key zufällig; bleibt bei erneutem Lauf)
#   5  searxng.service installieren (NICHT aktivieren), Selbsttest als Benutzer searxng (Einstellungen + Import)
#   6  nur mit --start: enable --now, Suche über den Socket als webgw, Gegenprobe als hermes, Speicher
#
# Danach von Hand (erst wenn --start gut aussah):
#   /etc/privatius/web-gateway.json:  "search": {"backend": "searxng"}   (optional "fallback_duckduckgo": true)
#   systemctl restart web-gateway
# Firewall (Besitzer, steht schon in system-cfg/nftables/privatius.nft):  meta skuid "searxng" jump egress_web
# Rückweg: systemctl disable --now searxng; Gateway-Config zurück auf "duckduckgo_html". Eine Generation von
#   src/venv bleibt als src.old/venv.old liegen.
#
# Nur für Tests ohne root/systemd: SXNG_TEST=1 SXNG_ROOT=/pfad bash install.sh (Pfade unter SXNG_ROOT,
#   keine Benutzer/Rechte/systemctl, Selbsttest als aktueller Benutzer).
# =============================================================================
set -euo pipefail
export LC_ALL=C.UTF-8
umask 022

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)

SEARXNG_REPO=https://github.com/searxng/searxng.git
SEARXNG_COMMIT=a7163d091037cae586c444b05f22ecca162bb492      # 2026-11-23, "[fix] duckduckgo_web engine …"
TEST=${SXNG_TEST:-0}
ROOT=${SXNG_ROOT:-}
PY=${SXNG_PYTHON:-/usr/bin/python3.12}
OPT=$ROOT/opt/privatius/searxng
ETC=$ROOT/etc/privatius/searxng
UNIT=$ROOT/etc/systemd/system/searxng.service
SOCK=/run/searxng/searxng.sock
SYSUSERS=/etc/sysusers.d/privatius-searxng.conf
STAMP=$(date +%Y%m%d-%H%M%S)

say()  { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
die()  { printf 'FEHLER: %s\n' "$*" >&2; exit 1; }
warn() { printf 'WARNUNG: %s\n' "$*" >&2; }
real() { [ "$TEST" = 1 ] && return 1 || return 0; }        # echter Lauf (root, systemd)?
asuser() {                                                   # asuser <user> <befehl…>: ohne Umgebung/Gruppen
    local u=$1; shift
    if real; then setpriv --reuid="$u" --regid="$(id -g "$u")" --clear-groups --reset-env -- "$@"
    else env -i PATH=/usr/bin:/bin "$@"; fi
}

START=0; CONTACT=""
while [ $# -gt 0 ]; do
    case "$1" in
        --start) START=1 ;;
        --contact) shift; CONTACT=${1:-} ;;
        *) die "unbekanntes Argument: $1 (erlaubt: --contact <mailto:…|https://…>, --start)" ;;
    esac
    shift
done
if [ -n "$CONTACT" ] && ! [[ "$CONTACT" =~ ^(mailto:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|https://[A-Za-z0-9./_~%?=#:-]+)$ ]]; then
    die "--contact muss mailto:name@domain oder https://… sein (ohne Leerzeichen, Anführungszeichen, &)"
fi
[ "$START" = 1 ] && ! real && die "--start nur im echten Lauf"

# ------------------------------------------------------------------------------------------- 1 ---
step "1  Prüfungen"
if real; then
    [ "$(id -u)" -eq 0 ] || die "nur als root"
    getent group webgw >/dev/null || die "Gruppe webgw fehlt (web-gateway nicht installiert?)"
    if ! id searxng >/dev/null 2>&1; then
        # Der Benutzer kommt mit fix-b6 (nft nennt ihn: meta skuid "searxng"); hier nur nachholen
        [ -f "$SYSUSERS" ] || install -m 0644 -o root -g root "$REPO/systemd/sysusers/privatius-searxng.conf" "$SYSUSERS"
        systemd-sysusers "$SYSUSERS"
    fi
    id searxng >/dev/null 2>&1 || die "Benutzer searxng fehlt"
    shell=$(getent passwd searxng | cut -d: -f7)
    [ "$shell" = /usr/sbin/nologin ] || warn "searxng hat Shell $shell (erwartet /usr/sbin/nologin)"
    for g in webgw web-fetch hermes wheel; do
        id -nG searxng | tr ' ' '\n' | grep -qx "$g" && die "searxng ist in Gruppe $g — darf nicht sein"
    done
    nft list chain inet privatius output 2>/dev/null | grep -q 'skuid "searxng"' \
        || warn 'nft: keine Regel für skuid "searxng" geladen (egress_web fehlt -> SearXNG hätte freien Ausgang)'
fi
command -v git >/dev/null || die "git fehlt (dnf install git-core)"
"$PY" -I -c 'import sys; sys.exit(sys.version_info[:2] != (3, 12))' || die "$PY ist nicht Python 3.12"
for f in opt/privatius/searxng/requirements.lock opt/privatius/searxng/settings.yml.template systemd/searxng.service; do
    [ -f "$REPO/$f" ] || die "fehlt im Repo: $f"
done
say "  ok (Commit $SEARXNG_COMMIT)"

install -d -m 0755 "$OPT"
install -m 0644 "$REPO/opt/privatius/searxng/requirements.lock" "$OPT/requirements.lock"
install -m 0644 "$REPO/opt/privatius/searxng/settings.yml.template" "$OPT/settings.yml.template"

# ------------------------------------------------------------------------------------------- 2 ---
step "2  Quellcode $SEARXNG_COMMIT"
if [ -d "$OPT/src/.git" ] && [ "$(git -C "$OPT/src" rev-parse HEAD 2>/dev/null)" = "$SEARXNG_COMMIT" ] \
   && [ -z "$(git -C "$OPT/src" status --porcelain --untracked-files=no)" ] && [ -f "$OPT/src/searx/version_frozen.py" ]; then
    say "  aktuell, nichts zu tun"
else
    rm -rf "$OPT/src.new"
    git init --quiet "$OPT/src.new"
    git -C "$OPT/src.new" remote add origin "$SEARXNG_REPO"
    # genau dieser Commit, ohne Verlauf (GitHub erlaubt das Holen per Commit-Hash)
    git -C "$OPT/src.new" fetch --quiet --depth 1 origin "$SEARXNG_COMMIT"
    git -C "$OPT/src.new" -c advice.detachedHead=false checkout --quiet --detach FETCH_HEAD
    [ "$(git -C "$OPT/src.new" rev-parse HEAD)" = "$SEARXNG_COMMIT" ] || die "falscher Commit ausgecheckt"
    # Version einfrieren (wie searx/version.py freeze, aber ohne SearXNG-Code als root auszuführen);
    # sonst ruft SearXNG bei jedem Start git auf und meldet Fehler
    ver=$(git -C "$OPT/src.new" show -s --date='format:%Y.%m.%d' --format='%cd+%h' HEAD)
    ver=${ver//.0/.}
    cat > "$OPT/src.new/searx/version_frozen.py" <<EOF
# SPDX-License-Identifier: AGPL-3.0-or-later
# erzeugt von opt/privatius/searxng/install.sh (Commit $SEARXNG_COMMIT)
VERSION_STRING = "$ver"
VERSION_TAG = "$ver"
DOCKER_TAG = "${ver/+/-}"
GIT_URL = "https://github.com/searxng/searxng"
GIT_BRANCH = "master"
EOF
    # Bytecode jetzt (der Dienst darf /opt nicht beschreiben); compileall führt nichts aus
    "$PY" -I -m compileall -q -j 0 "$OPT/src.new/searx" >/dev/null
    if [ -d "$OPT/src" ]; then rm -rf "$OPT/src.old"; mv "$OPT/src" "$OPT/src.old"; fi
    mv "$OPT/src.new" "$OPT/src"
    say "  ausgecheckt: $ver"
fi

# ------------------------------------------------------------------------------------------- 3 ---
step "3  venv (Hash-gepinnt)"
want=$(sha256sum "$OPT/requirements.lock" | cut -d' ' -f1)
if [ -x "$OPT/venv/bin/python3" ] && [ "$(cat "$OPT/venv/.lock-sha256" 2>/dev/null)" = "$want" ] \
   && "$OPT/venv/bin/python3" -I -m pip check >/dev/null 2>&1; then
    say "  aktuell, nichts zu tun"
else
    rm -rf "$OPT/venv.new"
    "$PY" -I -m venv "$OPT/venv.new"
    "$OPT/venv.new/bin/python3" -I -m pip install --quiet --no-cache-dir --disable-pip-version-check \
        --require-hashes --only-binary=:all: --no-deps -r "$OPT/requirements.lock"
    "$OPT/venv.new/bin/python3" -I -m pip check
    echo "$want" > "$OPT/venv.new/.lock-sha256"
    # venv nach dem Umbenennen: python3 -m … funktioniert, die Skripte in bin/ (Shebang venv.new) nicht —
    # die Unit startet deshalb "python3 -m granian"
    if [ -d "$OPT/venv" ]; then rm -rf "$OPT/venv.old"; mv "$OPT/venv" "$OPT/venv.old"; fi
    mv "$OPT/venv.new" "$OPT/venv"
    say "  installiert: $(grep -c '==' "$OPT/requirements.lock") Pakete"
fi
real && chown -R root:root "$OPT"

# ------------------------------------------------------------------------------------------- 4 ---
step "4  $ETC/settings.yml"
if real; then install -d -m 0750 -o root -g searxng "$ETC"; else install -d -m 0750 "$ETC"; fi
cur="$ETC/settings.yml"
secret=$(sed -n 's/^  secret_key: "\([0-9a-f]\{64\}\)"$/\1/p' "$cur" 2>/dev/null | head -n1 || true)
[ -n "$secret" ] || secret=$("$PY" -I -c 'import secrets; print(secrets.token_hex(32))')
[ -n "$CONTACT" ] || CONTACT=$(sed -n 's/^  contact_url: "\(.*\)"$/\1/p' "$cur" 2>/dev/null | head -n1 || true)
new=$(mktemp "$ETC/.settings.XXXXXX")
trap 'rm -f "$new"' EXIT
if [ -n "$CONTACT" ]; then
    sed -e "s|@@SECRET_KEY@@|$secret|" -e "s|@@CONTACT_URL@@|\"$CONTACT\"|" "$OPT/settings.yml.template" > "$new"
else
    sed -e "s|@@SECRET_KEY@@|$secret|" -e "s|@@CONTACT_URL@@|false|" -e '/#WIKI#/d' "$OPT/settings.yml.template" > "$new"
    warn "kein --contact: Wikipedia/Wikidata bleiben aus (nur duckduckgo, qwant)"
fi
grep -q '@@' "$new" && die "Vorlage: Platzhalter nicht ersetzt"
"$OPT/venv/bin/python3" -I -c 'import sys, yaml; d = yaml.safe_load(open(sys.argv[1]))
assert "json" in d["search"]["formats"] and d["server"]["limiter"] is False and d["server"]["image_proxy"] is False
assert len(d["server"]["secret_key"]) == 64' "$new" || die "erzeugte settings.yml ungültig"
if [ -f "$cur" ] && cmp -s "$new" "$cur"; then
    say "  unverändert"
else
    [ -f "$cur" ] && cp -p "$cur" "$cur.bak-$STAMP" && say "  alte Fassung: $cur.bak-$STAMP"
    chmod 0640 "$new"
    real && chown root:searxng "$new"
    mv "$new" "$cur"
    say "  geschrieben (secret_key ${secret:0:6}…, Kontakt: ${CONTACT:-keiner})"
fi
if [ ! -f "$ETC/limiter.toml" ]; then
    # leer: server.limiter ist aus; die Datei verhindert nur die Warnung "missing config file" beim Start
    printf '# leer — server.limiter: false (nur das web-gateway fragt an, über einen Unix-Socket)\n' > "$ETC/limiter.toml"
    chmod 0640 "$ETC/limiter.toml"
    real && chown root:searxng "$ETC/limiter.toml"
fi

# ------------------------------------------------------------------------------------------- 5 ---
step "5  Unit und Selbsttest"
install -d -m 0755 "$(dirname "$UNIT")"
install -m 0644 "$REPO/systemd/searxng.service" "$UNIT"
if real; then
    systemctl daemon-reload
    systemd-analyze verify "$UNIT" 2>&1 | grep -v '^$' | sed 's/^/  verify: /' || true
    if command -v restorecon >/dev/null && selinuxenabled 2>/dev/null; then
        restorecon -R "$OPT" "$ETC" "$UNIT"
    fi
fi
# als searxng (ohne Gruppen, ohne Umgebung): Einstellungen lesbar, Version eingefroren, json an, App lädt
asuser searxng env SEARXNG_SETTINGS_PATH="$ETC/settings.yml" "$OPT/venv/bin/python3" -I -B -c '
import logging, sys
logging.disable(logging.WARNING)
sys.path.insert(0, sys.argv[1])
import searx.version, searx.webapp
from searx import settings
from searx.engines import engines
assert "json" in settings["search"]["formats"]
assert "+" in searx.version.VERSION_STRING, searx.version.VERSION_STRING
print("  SearXNG", searx.version.VERSION_STRING, "| Maschinen:", ", ".join(sorted(engines)))' "$OPT/src" \
    || die "Selbsttest fehlgeschlagen"

if [ "$START" != 1 ]; then
    say ""
    say "Fertig — searxng.service ist installiert, aber NICHT aktiviert. Weiter mit:  $0 --start"
    exit 0
fi

# ------------------------------------------------------------------------------------------- 6 ---
step "6  Start und Test über den Socket"
systemctl enable --now searxng
for _ in $(seq 1 60); do [ -S "$SOCK" ] && break; sleep 0.5; done
[ -S "$SOCK" ] || { journalctl -u searxng -n 30 --no-pager; die "Socket $SOCK fehlt nach 30 s"; }
stat -c '  Socket: %A %U:%G' "$SOCK"
stat -c '  Verzeichnis: %A %U:%G' "$(dirname "$SOCK")"
probe=$(mktemp /run/searxng-probe.XXXXXX)
cat > "$probe" <<'EOF'
import http.client, json, socket, sys, urllib.parse
class U(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost", timeout=30)
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(30)
        self.sock.connect(sys.argv[1])
try:
    c = U()
    c.request("GET", "/search?" + urllib.parse.urlencode({"q": sys.argv[2], "format": "json", "language": "de-DE"}))
    r = c.getresponse()
    d = json.loads(r.read())
except PermissionError:
    print("  kein Zugriff (PermissionError)"); sys.exit(3)
print(f"  HTTP {r.status}, {len(d.get('results', []))} Treffer, {len(d.get('infoboxes', []))} Infoboxen,"
      f" ausgefallen: {d.get('unresponsive_engines') or '-'}")
sys.exit(0 if r.status == 200 else 2)
EOF
chmod 0644 "$probe"
say "  als webgw (wie das Gateway):"
asuser webgw "$PY" -I "$probe" "$SOCK" "Grundsteuer Hessen" || warn "Anfrage als webgw fehlgeschlagen"
if id hermes >/dev/null 2>&1; then
    say "  Gegenprobe als hermes (muss abgewiesen werden):"
    if asuser hermes "$PY" -I "$probe" "$SOCK" test 2>/dev/null; then
        warn "hermes erreicht SearXNG direkt — Rechte von $SOCK prüfen!"
    fi
fi
rm -f "$probe"
sleep 2
say "  Speicher: $(systemctl show -p MemoryCurrent --value searxng | awk '{printf "%.0f MiB (cgroup)", $1/1048576}')," \
    "RSS: $(ps -o rss= --ppid "$(systemctl show -p MainPID --value searxng)" -p "$(systemctl show -p MainPID --value searxng)" | awk '{s+=$1} END {printf "%.0f MiB", s/1024}')"
say ""
say "Läuft. Gateway umstellen: /etc/privatius/web-gateway.json \"search\": {\"backend\": \"searxng\"}; systemctl restart web-gateway"
