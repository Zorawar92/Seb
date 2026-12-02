#!/usr/bin/env bash
# Costruisce il pacchetto .deb (Debian, Ubuntu, Linux Mint).
#
# Uso: ./deploy/build-deb.sh [VERSIONE] [ARCHITETTURA] [BINARIO]
#   es. ./deploy/build-deb.sh 0.1.0 amd64 target/release/kiosk-session
#
# Il pacchetto installa il binario, le unità systemd e i file di supporto.
# Non modifica la configurazione del sistema: per mascherare le console
# virtuali e abilitare i servizi va eseguito /usr/share/kiosk/install.sh.

set -euo pipefail

VERSION="${1:-0.1.0}"
ARCH="${2:-amd64}"
BIN="${3:-target/release/kiosk-session}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${OUT_DIR:-$ROOT/dist}"

if [[ ! -f "$BIN" ]]; then
  echo "Binario non trovato: $BIN (compilare con: cargo build --release)" >&2
  exit 1
fi
if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "dpkg-deb non è disponibile (serve un sistema Debian/Ubuntu)" >&2
  exit 1
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
PKG="$STAGE/kiosk-session_${VERSION}_${ARCH}"

mkdir -p "$PKG/DEBIAN" "$PKG/usr/bin" "$PKG/lib/systemd/system" \
  "$PKG/usr/lib/tmpfiles.d" "$PKG/usr/share/kiosk" "$PKG/etc/kiosk"

install -m 0755 "$BIN" "$PKG/usr/bin/kiosk-session"
install -m 0644 "$ROOT/deploy/kiosk-session.service" "$PKG/lib/systemd/system/"
install -m 0644 "$ROOT/deploy/kiosk-console.service" "$PKG/lib/systemd/system/"
install -m 0644 "$ROOT/deploy/kiosk.tmpfiles" "$PKG/usr/lib/tmpfiles.d/kiosk.conf"
install -m 0644 "$ROOT/deploy/10-kiosk-logind.conf" "$PKG/usr/share/kiosk/"
install -m 0644 "$ROOT/deploy/99-kiosk-sysctl.conf" "$PKG/usr/share/kiosk/"
install -m 0755 "$ROOT/deploy/install.sh" "$PKG/usr/share/kiosk/install.sh"

cat >"$PKG/etc/kiosk/session.conf.example" <<EOF
# Configurazione di esempio. Rinominare in session.conf e adattare.
# Generare una configurazione completa con:
#   kiosk-session gen-config --start-url https://esempio.it/esame --allowed 'https://esempio.it/*'
session.name = "kiosk"
start_url = "https://esempio.it/esame"
allowed_url = "https://esempio.it/*"
quit_password_hash = "<INSERISCI L'HASH GENERATO DA: kiosk-session hash-password>"
browser.command = "/usr/bin/chromium"
browser.args = "--kiosk --app={start_url} --proxy-server=http://127.0.0.1:{proxy_port} --disable-quic --no-first-run --no-default-browser-check --user-data-dir=/var/lib/kiosk/chromium"
compositor.command = "/usr/bin/cage"
compositor.args = "-- {browser}"
lockdown.kill_other_processes = true
lockdown.require_checks = true
restart.max_attempts = 5
restart.delay_seconds = 2
admin.socket = "/run/kiosk/admin.sock"
log.path = "/var/log/kiosk/session.log"
EOF
chmod 0644 "$PKG/etc/kiosk/session.conf.example"

cat >"$PKG/DEBIAN/control" <<EOF
Package: kiosk-session
Version: $VERSION
Section: utils
Priority: optional
Architecture: $ARCH
Maintainer: kiosk-session maintainers <kiosk@example.invalid>
Recommends: cage, chromium | chromium-browser
Description: Sessione kiosk per Linux
 Sessione bloccata che avvia un browser a tutto schermo, filtra la rete
 con un proxy locale e consente l'uscita solo con una password.
 .
 Progetto indipendente: non è Safe Exam Browser e non permette di sostenere
 esami basati su SEB.
EOF

cat >"$PKG/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
cat <<'MSG'
kiosk-session installato.

Il pacchetto non ha modificato la configurazione del sistema. Per usare la
macchina come chiosco (maschera le console virtuali, disattiva Ctrl+Alt+Del):

    sudo /usr/share/kiosk/install.sh

Poi creare /etc/kiosk/session.conf (vedi /etc/kiosk/session.conf.example).
MSG
EOF
chmod 0755 "$PKG/DEBIAN/postinst"

mkdir -p "$OUT_DIR"
dpkg-deb --root-owner-group --build "$PKG" "$OUT_DIR/"
echo "Pacchetto creato in $OUT_DIR"
