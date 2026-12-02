#!/usr/bin/env bash
# Configurazione di una macchina Linux come chiosco.
#
# Uso:
#   sudo ./deploy/install.sh [--yes] [--binary PERCORSO]
#   sudo /usr/share/kiosk/install.sh [--yes]      (dopo l'installazione del .deb)
#
# ATTENZIONE: questo script maschera le console virtuali (tty1-tty6),
# disattiva Ctrl+Alt+Del e riavvia systemd-logind. Non eseguirlo su un PC
# desktop in uso: dopo l'installazione le altre console non mostrano più
# alcun prompt di login.
#
# Per annullare:
#   systemctl disable --now kiosk-session.service kiosk-console.service
#   systemctl unmask getty@tty1.service getty@tty2.service getty@tty3.service \
#       getty@tty4.service getty@tty5.service getty@tty6.service ctrl-alt-del.target
#   rm -f /etc/systemd/system/kiosk-*.service /etc/tmpfiles.d/kiosk.conf \
#       /etc/systemd/logind.conf.d/10-kiosk.conf /etc/sysctl.d/99-kiosk.conf
#   systemctl daemon-reload && systemctl restart systemd-logind

set -euo pipefail

ASSUME_YES=0
BIN_SRC=""
ARGS=("$@")
i=0
while [[ $i -lt ${#ARGS[@]} ]]; do
  arg="${ARGS[$i]}"
  case "$arg" in
    --yes) ASSUME_YES=1 ;;
    --binary)
      i=$((i + 1))
      BIN_SRC="${ARGS[$i]:-}"
      ;;
    *) BIN_SRC="$arg" ;;
  esac
  i=$((i + 1))
done

PREFIX="/usr/bin"
CONF_DIR="/etc/kiosk"
LOG_DIR="/var/log/kiosk"
STATE_DIR="/var/lib/kiosk"
KIOSK_USER="kiosk"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Eseguire come root: sudo $0" >&2
  exit 1
fi

# Cerca un file di supporto nella directory dello script o in quella del pacchetto.
find_file() {
  local name="$1" candidate
  for candidate in "$HERE/$name" "/usr/share/kiosk/$name"; do
    if [[ -f "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  echo "File non trovato: $name" >&2
  return 1
}

if [[ -n "$BIN_SRC" && ! -f "$BIN_SRC" ]]; then
  echo "Binario non trovato: $BIN_SRC" >&2
  echo "Compilare prima con: cargo build --release" >&2
  exit 1
fi

if [[ "$ASSUME_YES" -ne 1 ]]; then
  echo "Questo script configurerà la macchina come chiosco:"
  echo "  - utente di sistema '$KIOSK_USER'"
  echo "  - console virtuali tty1-tty6 mascherate"
  echo "  - Ctrl+Alt+Del e SysRq disattivati"
  echo "  - riavvio di systemd-logind"
  echo
  read -r -p "Continuare? [s/N] " answer
  case "$answer" in
    s | S | y | Y) ;;
    *)
      echo "Annullato."
      exit 1
      ;;
  esac
fi

echo "== Utente dedicato =="
if ! id -u "$KIOSK_USER" >/dev/null 2>&1; then
  useradd --system --create-home --home-dir "$STATE_DIR" --shell /usr/sbin/nologin "$KIOSK_USER"
fi

echo "== Directory =="
install -d -m 0755 "$CONF_DIR"
install -d -o "$KIOSK_USER" -g "$KIOSK_USER" -m 0755 "$LOG_DIR" "$STATE_DIR"
install -d -o "$KIOSK_USER" -g "$KIOSK_USER" -m 0700 "$STATE_DIR/chromium"

echo "== Binario =="
if [[ -n "$BIN_SRC" ]]; then
  install -m 0755 "$BIN_SRC" "$PREFIX/kiosk-session"
elif [[ ! -x "$PREFIX/kiosk-session" ]]; then
  echo "Nessun binario in $PREFIX/kiosk-session: indicare --binary PERCORSO" >&2
  exit 1
fi

echo "== Unità e configurazioni di sistema =="
# Se le unità sono già installate dal pacchetto, non vengono sovrascritte.
for unit in kiosk-session.service kiosk-console.service; do
  if [[ ! -f "/lib/systemd/system/$unit" && ! -f "/usr/lib/systemd/system/$unit" ]]; then
    install -m 0644 "$HERE/$unit" "/etc/systemd/system/$unit"
  fi
done
if [[ ! -f /usr/lib/tmpfiles.d/kiosk.conf ]]; then
  install -m 0644 "$(find_file kiosk.tmpfiles)" /etc/tmpfiles.d/kiosk.conf
fi
install -d -m 0755 /etc/systemd/logind.conf.d
install -m 0644 "$(find_file 10-kiosk-logind.conf)" /etc/systemd/logind.conf.d/10-kiosk.conf
install -m 0644 "$(find_file 99-kiosk-sysctl.conf)" /etc/sysctl.d/99-kiosk.conf

echo "== Mascheratura di getty e Ctrl+Alt+Del =="
for n in 1 2 3 4 5 6; do
  systemctl mask "getty@tty${n}.service"
done
systemctl mask ctrl-alt-del.target

echo "== Ricarica =="
systemd-tmpfiles --create /etc/tmpfiles.d/kiosk.conf
sysctl --system >/dev/null
systemctl daemon-reload
systemctl restart systemd-logind

cat <<EOF

Configurazione completata.

1. Creare la configurazione (poi sostituire l'hash della password):
   sudo $PREFIX/kiosk-session gen-config \\
       --start-url https://esempio.it/esame \\
       --allowed 'https://esempio.it/*' | sudo tee $CONF_DIR/session.conf

2. Impostare la password di uscita e incollare l'hash in $CONF_DIR/session.conf:
   sudo $PREFIX/kiosk-session hash-password

3. Policy per Chromium (facoltativo, difesa in profondità):
   sudo $PREFIX/kiosk-session render-policies --config $CONF_DIR/session.conf \\
       | sudo tee /etc/chromium/policies/managed/50-kiosk.json

4. Abilitare i servizi:
   sudo systemctl enable --now kiosk-session.service kiosk-console.service

5. Verificare:
   sudo -u $KIOSK_USER $PREFIX/kiosk-session check --config $CONF_DIR/session.conf

La sessione parte su tty1; la console di amministrazione è su tty2.
EOF
