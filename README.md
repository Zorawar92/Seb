# Kiosk Linux: sessione bloccata in Rust

Sessione kiosk per Linux: avvia un browser a tutto schermo sotto un
compositor Wayland, filtra la rete con un proxy locale, termina i processi
estranei dell'utente e consente l'uscita solo con una password.

## Avviso: questo non è Safe Exam Browser

- Il repository non contiene codice di Safe Exam Browser. Quando il progetto
  è stato scritto conteneva solo `LICENSE` e `README.md`.
- Questo progetto è indipendente e non è affiliato a SEB.
- Non calcola e non riproduce il *Browser Exam Key* né il *Config Key* di SEB.
  Un sistema d'esame basato su SEB verifica quelle chiavi e rifiuta client
  diversi da quelli ufficiali, quindi **questo programma non permette di
  sostenere un esame SEB**.
- Non contiene funzioni per uscire dalla sessione senza password, per
  nascondere macchine virtuali o per eludere i controlli.

Se devi sostenere un esame che usa SEB, le strade legittime sono un sistema
supportato (Windows 10/11, macOS, iPad) oppure un'alternativa concordata con
l'ateneo.

## Download

I binari sono compilati e testati da GitHub Actions a ogni push
(`.github/workflows/build.yml`) e pubblicati nella pagina **Releases** del
repository:

| File | Per chi |
| --- | --- |
| `kiosk-session_<versione>_amd64.deb` | Linux Mint, Ubuntu, Debian (amd64) |
| `kiosk-session_<versione>_linux_amd64.tar.gz` | archivio portabile per qualsiasi distribuzione Linux x86-64 (include binario statico, unità systemd e script `deploy/install.sh`) |
| `kiosk-session-static-amd64` | qualsiasi Linux x86-64 con glibc oppure musl: binario statico singolo |
| `kiosk-session-glibc-amd64` | binario dinamico singolo |
| `SHA256SUMS.txt` | somme SHA-256 di tutti i file pubblicati |

Il `.deb` è costruito su Ubuntu 22.04 e richiede glibc 2.35 o successivo
(Mint 21 e 22, Ubuntu 22.04 e successivi, Debian 12 e successivi). Il binario
statico non ha questo vincolo.

## Installazione su Linux Mint

```sh
sudo apt install ./kiosk-session_0.1.0_amd64.deb
sudo apt install cage chromium          # oppure chromium-browser
```

Il pacchetto **non** modifica la configurazione del sistema. Per trasformare
la macchina in un chiosco (maschera le console virtuali, disattiva
Ctrl+Alt+Del e SysRq) va eseguito lo script di configurazione, che chiede
conferma:

```sh
sudo /usr/share/kiosk/install.sh
```

Poi:

```sh
# 1. configurazione (poi sostituire l'hash della password)
sudo kiosk-session gen-config \
    --start-url https://esempio.it/esame \
    --allowed 'https://esempio.it/*' | sudo tee /etc/kiosk/session.conf

# 2. password di uscita: incollare l'hash in /etc/kiosk/session.conf
sudo kiosk-session hash-password

# 3. avvio
sudo systemctl enable --now kiosk-session.service kiosk-console.service
```

La sessione parte su tty1, la console di amministrazione è su tty2.

Attenzione: `install.sh` è pensato per una macchina dedicata. Dopo
l'esecuzione, le console tty1-tty6 non mostrano più alcun prompt di login.

## Compilazione dal sorgente

```sh
cargo test --workspace
cargo build --release
sudo ./deploy/install.sh --binary target/release/kiosk-session
```

Il progetto non ha dipendenze esterne: basta un toolchain Rust stabile.
Per un binario statico:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

Per costruire il pacchetto `.deb`:

```sh
./deploy/build-deb.sh 0.1.0 amd64 target/release/kiosk-session
```

## Architettura

```
systemd, tty1:  kiosk-session run
  ├─ controlli di lockdown (se falliscono la sessione non parte)
  ├─ socket di amministrazione  /run/kiosk/admin.sock  (0600)
  ├─ proxy filtrante            127.0.0.1:<porta effimera>
  └─ cage (compositor Wayland)  →  chromium --kiosk --app=… --proxy-server=…
systemd, tty2:  kiosk-session console  →  password  →  QUIT sul socket
```

- **Lockdown di sistema**: le unità `getty@tty1..6` e `ctrl-alt-del.target`
  sono mascherate, `kernel.sysrq=0`, `NAutoVTs=0`. Non esistono altre
  sessioni interattive su cui passare.
- **Politica sugli URL**: regole di consenso e divieto con caratteri jolly.
  L'ordine è: divieto, consenso, poi divieto per predefinito. Il proxy
  applica la politica a ogni richiesta.
- **Uscita**: solo con la password di uscita, verificata dalla sessione
  (PBKDF2-HMAC-SHA256). La console non legge file di configurazione.
- **Log**: ogni evento è una riga JSON in `/var/log/kiosk/session.log`.
- **Integrità**: SHA-256 dell'eseguibile confrontato con il valore atteso
  nella configurazione, se impostato.

## Configurazione

Righe `chiave = valore`, commenti con `#`. Le chiavi sconosciute o ripetute
sono errori.

| Chiave | Obbligatoria | Significato |
| --- | --- | --- |
| `start_url` | sì | pagina iniziale, deve usare `https://` |
| `allowed_url` | sì | regola di consenso, ripetibile |
| `blocked_url` | no | regola di divieto, ripetibile |
| `quit_password_hash` | sì | hash generato da `hash-password` |
| `browser.command` | sì | eseguibile del browser |
| `browser.args` | no | argomenti separati da spazi; `{start_url}` e `{proxy_port}` sono sostituiti |
| `compositor.command` | no | compositor Wayland (per esempio `cage`) |
| `compositor.args` | no | argomenti; `{browser}` è sostituito dal comando del browser |
| `lockdown.kill_other_processes` | no | termina gli altri processi dell'utente (predefinito: no) |
| `lockdown.require_checks` | no | non avviare se i controlli falliscono (predefinito: sì) |
| `restart.max_attempts` | no | riavvii del motore dopo un'uscita anomala (0 = illimitati) |
| `restart.delay_seconds` | no | attesa tra i riavvii |
| `admin.socket` | no | percorso del socket di amministrazione |
| `log.path` | no | percorso del log |
| `integrity.expected_sha256` | no | SHA-256 atteso dell'eseguibile |

`lockdown.kill_other_processes = true` termina tutti i processi dell'utente
che avvia la sessione: usare solo con un utente dedicato, mai su un desktop
in uso.

## Comandi

```
kiosk-session run --config FILE [--dry-run]
kiosk-session console [--socket PATH]
kiosk-session check --config FILE
kiosk-session hash-password [--iterations N] [--stdin]
kiosk-session gen-config --start-url URL --allowed PATTERN [--allowed PATTERN]...
kiosk-session render-policies --config FILE
```

`render-policies` stampa le policy gestite di Chromium (blocco degli URL,
strumenti per sviluppatori, navigazione in incognito): sono una difesa in
profondità rispetto al proxy.

## Limiti

- **HTTPS**: il proxy vede solo `CONNECT host:porta`, quindi filtra l'host ma
  non il percorso. Le regole sui percorsi valgono per l'HTTP in chiaro; per
  HTTPS vanno affiancate dalle policy del browser (`render-policies`).
- **Motore**: viene usato un browser esterno in modalità chiosco. Non c'è un
  motore web integrato, quindi niente API per la pagina (niente equivalente
  della JavaScript API di SEB).
- **Integrità**: è un hash, non una firma. Chi può scrivere il binario può
  anche cambiare la configurazione.
- **Amministratore locale**: chi ha i permessi di root può sempre aggirare il
  chiosco. È lo stesso modello di minaccia di SEB.
- **Dipendenze di sistema**: servono systemd, un compositor Wayland (cage) e
  un browser basato su Chromium. Il binario non li include.
- **Architettura**: i binari pubblicati sono solo per x86-64.

## Licenza

GPL-3.0-only. Il codice è originale e non deriva dal codice sorgente di SEB.
