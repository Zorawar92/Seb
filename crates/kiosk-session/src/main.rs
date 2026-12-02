//! `kiosk-session`: sessione kiosk per Linux.
//!
//! Comandi:
//!   run              avvia la sessione bloccata (servizio systemd su tty1)
//!   console          console di amministrazione (servizio systemd su tty2)
//!   check            esegue i controlli di lockdown e li stampa
//!   hash-password    genera l'hash della password di uscita
//!   gen-config       stampa una configurazione di esempio
//!   render-policies  stampa le policy gestite per Chromium
//!
//! Progetto indipendente: non è Safe Exam Browser e non ne riproduce le chiavi.

use std::error::Error;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use kiosk_core::config::Config;
use kiosk_core::crypto::{self, PasswordHash};
use kiosk_core::eventlog::{self, EventLog, Value};
use kiosk_core::ipc::{self, AdminServer};
use kiosk_core::lockdown;
use kiosk_core::policy::UrlPolicy;
use kiosk_core::process;
use kiosk_core::proxy::{self, ProxyConfig};

const DEFAULT_ADMIN_SOCKET: &str = "/run/kiosk/admin.sock";
const DEFAULT_LOG_PATH: &str = "/var/log/kiosk/session.log";
const PASSWORD_PLACEHOLDER: &str =
    "<INSERISCI L'HASH GENERATO DA: kiosk-session hash-password>";

/// Opzioni che non richiedono un valore.
const FLAGS: &[&str] = &["dry-run", "stdin"];

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let result: Result<(), Box<dyn Error>> = match args.get(1).map(|s| s.as_str()) {
        Some("run") => cmd_run(&args[2..]),
        Some("console") => cmd_console(&args[2..]),
        Some("check") => cmd_check(&args[2..]),
        Some("hash-password") => cmd_hash_password(&args[2..]),
        Some("gen-config") => cmd_gen_config(&args[2..]),
        Some("render-policies") => cmd_render_policies(&args[2..]),
        Some("help") | Some("--help") | Some("-h") | None => {
            print_usage();
            Ok(())
        }
        Some(other) => Err(format!("comando sconosciuto: {}", other).into()),
    };
    if let Err(e) = result {
        eprintln!("errore: {}", e);
        std::process::exit(1);
    }
}

fn print_usage() {
    println!("kiosk-session: sessione kiosk per Linux");
    println!("(progetto indipendente: non è Safe Exam Browser e non ne riproduce le chiavi)");
    println!();
    println!("Uso:");
    println!("  kiosk-session run --config FILE [--dry-run]");
    println!("  kiosk-session console [--socket PATH]");
    println!("  kiosk-session check --config FILE");
    println!("  kiosk-session hash-password [--iterations N] [--stdin]");
    println!("  kiosk-session gen-config --start-url URL --allowed PATTERN [--allowed PATTERN]...");
    println!("  kiosk-session render-policies --config FILE");
}

struct Options {
    pairs: Vec<(String, String)>,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, Box<dyn Error>> {
        let mut pairs = Vec::new();
        let mut i = 0;
        while i < args.len() {
            let arg = &args[i];
            let key = match arg.strip_prefix("--") {
                Some(k) if !k.is_empty() => k.to_string(),
                _ => return Err(format!("argomento inatteso: {}", arg).into()),
            };
            if FLAGS.contains(&key.as_str()) {
                pairs.push((key, "true".to_string()));
                i += 1;
                continue;
            }
            if i + 1 >= args.len() {
                return Err(format!("manca il valore per --{}", key).into());
            }
            pairs.push((key, args[i + 1].clone()));
            i += 2;
        }
        Ok(Options { pairs })
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn all(&self, key: &str) -> Vec<&str> {
        self.pairs
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    fn require(&self, key: &str) -> Result<&str, Box<dyn Error>> {
        match self.get(key) {
            Some(v) => Ok(v),
            None => Err(format!("manca l'opzione --{}", key).into()),
        }
    }
}

fn open_log(cfg: &Config) -> EventLog {
    let path = cfg.get_str("log.path").unwrap_or(DEFAULT_LOG_PATH);
    match EventLog::open(Path::new(path)) {
        Ok(log) => log,
        Err(e) => {
            eprintln!(
                "impossibile aprire il log {}: {} (uso lo standard output)",
                path, e
            );
            EventLog::to_stdout()
        }
    }
}

/// Compone la riga di comando del motore: il browser, eventualmente
/// avvolto da un compositor Wayland.
fn build_engine_command(
    cfg: &Config,
    start_url: &str,
    proxy_port: u16,
) -> Result<(String, Vec<String>), Box<dyn Error>> {
    let browser_cmd = cfg.require_str("browser.command")?.to_string();
    let port = proxy_port.to_string();
    let browser_args: Vec<String> = cfg
        .get_str("browser.args")
        .unwrap_or("")
        .split_whitespace()
        .map(|a| a.replace("{start_url}", start_url).replace("{proxy_port}", &port))
        .collect();

    let compositor = cfg.get_str("compositor.command").filter(|s| !s.is_empty());
    match compositor {
        Some(program) => {
            let mut args: Vec<String> = Vec::new();
            for token in cfg.get_str("compositor.args").unwrap_or("").split_whitespace() {
                if token == "{browser}" {
                    args.push(browser_cmd.clone());
                    args.extend(browser_args.iter().cloned());
                } else {
                    args.push(token.to_string());
                }
            }
            Ok((program.to_string(), args))
        }
        None => Ok((browser_cmd, browser_args)),
    }
}

fn spawn_engine(program: &str, args: &[String]) -> io::Result<Child> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    cmd.stdin(Stdio::null());
    // Ambiente minimale: il chiosco non eredita variabili non necessarie.
    cmd.env_clear();
    for key in [
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "XDG_RUNTIME_DIR",
        "DISPLAY",
        "WAYLAND_DISPLAY",
    ] {
        if let Ok(value) = std::env::var(key) {
            cmd.env(key, value);
        }
    }
    cmd.spawn()
}

fn cmd_run(args: &[String]) -> Result<(), Box<dyn Error>> {
    let opts = Options::parse(args)?;
    let config_path = PathBuf::from(opts.require("config")?);
    let dry_run = opts.get("dry-run").is_some();

    let cfg = Config::load(&config_path)?;
    cfg.validate()?;
    let log = Arc::new(open_log(&cfg));
    let session_name = cfg.get_str("session.name").unwrap_or("kiosk").to_string();
    log.log(
        "session_start",
        &[
            ("name", Value::Str(session_name.as_str())),
            ("config", Value::Str(&config_path.to_string_lossy())),
            ("dry_run", Value::Bool(dry_run)),
        ],
    );

    // 1. Controlli di lockdown: se la macchina non è configurata come
    //    previsto, la sessione non parte (fail-closed).
    if cfg.get_bool("lockdown.require_checks")?.unwrap_or(true) {
        let results = lockdown::run_all(&cfg);
        lockdown::print_report(&results);
        let failed = lockdown::has_failures(&results);
        log.log(
            "lockdown_check",
            &[
                ("failed", Value::Bool(failed)),
                ("unknown", Value::Bool(lockdown::has_unknowns(&results))),
            ],
        );
        if failed {
            return Err("controlli di lockdown falliti: sessione non avviata".into());
        }
    }

    // 2. Socket di amministrazione: l'uscita richiede la password.
    let hash = PasswordHash::parse(cfg.require_str("quit_password_hash")?)?;
    let socket_path = PathBuf::from(cfg.get_str("admin.socket").unwrap_or(DEFAULT_ADMIN_SOCKET));
    let quit = Arc::new(AtomicBool::new(false));
    let server = AdminServer::bind(&socket_path, Arc::clone(&quit))?;
    let log_admin = Arc::clone(&log);
    let verify = move |password: &str| -> bool { hash.verify(password) };
    let _ = thread::spawn(move || server.run(verify, log_admin));
    log.log(
        "admin_socket_ready",
        &[("path", Value::Str(&socket_path.to_string_lossy()))],
    );

    // 3. Proxy filtrante: applica la politica sugli URL.
    let policy = UrlPolicy::new(
        cfg.get_all("allowed_url").to_vec(),
        cfg.get_all("blocked_url").to_vec(),
    );
    let proxy = proxy::start(ProxyConfig {
        policy,
        log: Arc::clone(&log),
        connect_timeout: Duration::from_secs(10),
        io_timeout: Duration::from_secs(60),
    })?;
    log.log(
        "proxy_started",
        &[("port", Value::Int(proxy.port() as i64))],
    );

    // 4. Motore: compositor (facoltativo) + browser in modalità chiosco.
    let start_url = cfg.require_str("start_url")?.to_string();
    let (program, engine_args) = build_engine_command(&cfg, &start_url, proxy.port())?;
    log.log("engine_command", &[("program", Value::Str(&program))]);
    for arg in &engine_args {
        log.log("engine_arg", &[("arg", Value::Str(arg.as_str()))]);
    }

    if dry_run {
        println!("programma: {}", program);
        for arg in &engine_args {
            println!("  argomento: {}", arg);
        }
        proxy.shutdown();
        let _ = fs::remove_file(&socket_path);
        log.log("session_end", &[("reason", Value::Str("dry-run"))]);
        return Ok(());
    }

    // 5. Supervisione: il motore viene riavviato se termina inaspettatamente.
    let max_attempts = cfg.get_u32("restart.max_attempts")?.unwrap_or(5);
    let delay = Duration::from_secs(cfg.get_u32("restart.delay_seconds")?.unwrap_or(2) as u64);
    let kill_others = cfg
        .get_bool("lockdown.kill_other_processes")?
        .unwrap_or(false);
    let self_pid = std::process::id();
    let mut attempts: u32 = 0;
    let mut reason = "quit";

    'supervise: loop {
        if quit.load(Ordering::SeqCst) {
            break;
        }
        if kill_others {
            process::terminate_others(&[self_pid], Duration::from_millis(1500), &log);
        }
        log.log(
            "engine_start",
            &[("attempt", Value::Int(attempts as i64 + 1))],
        );
        let mut child = match spawn_engine(&program, &engine_args) {
            Ok(child) => child,
            Err(e) => {
                log.log(
                    "engine_spawn_failed",
                    &[("error", Value::Str(&e.to_string()))],
                );
                attempts += 1;
                if max_attempts != 0 && attempts > max_attempts {
                    reason = "spawn_failed";
                    break 'supervise;
                }
                thread::sleep(delay);
                continue 'supervise;
            }
        };
        let pid = child.id();
        log.log("engine_running", &[("pid", Value::Int(pid as i64))]);

        loop {
            if quit.load(Ordering::SeqCst) {
                log.log("engine_stop", &[("pid", Value::Int(pid as i64))]);
                let _ = child.kill();
                let _ = child.wait();
                break 'supervise;
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    log.log(
                        "engine_exit",
                        &[
                            ("pid", Value::Int(pid as i64)),
                            ("status", Value::Str(&status.to_string())),
                        ],
                    );
                    break;
                }
                Ok(None) => thread::sleep(Duration::from_millis(250)),
                Err(e) => {
                    log.log(
                        "engine_wait_error",
                        &[("error", Value::Str(&e.to_string()))],
                    );
                    break;
                }
            }
        }

        attempts += 1;
        if max_attempts != 0 && attempts > max_attempts {
            log.log(
                "engine_giving_up",
                &[("attempts", Value::Int(attempts as i64))],
            );
            reason = "giving_up";
            break;
        }
        thread::sleep(delay);
    }

    proxy.shutdown();
    let _ = fs::remove_file(&socket_path);
    log.log("session_end", &[("reason", Value::Str(reason))]);
    Ok(())
}

fn cmd_console(args: &[String]) -> Result<(), Box<dyn Error>> {
    let opts = Options::parse(args)?;
    let socket = PathBuf::from(opts.get("socket").unwrap_or(DEFAULT_ADMIN_SOCKET));
    println!();
    println!("=== Console di amministrazione del chiosco ===");
    println!("Per terminare la sessione inserisci la password di uscita.");
    println!();
    let mut failures = 0;
    loop {
        let password = read_password("Password di uscita: ")?;
        if password.is_empty() {
            continue;
        }
        match ipc::send_quit(&socket, &password) {
            Ok(true) => {
                println!("Password corretta: sessione terminata.");
                return Ok(());
            }
            Ok(false) => println!("Password errata."),
            Err(e) => println!("Impossibile contattare la sessione ({}).", e),
        }
        failures += 1;
        if failures >= 5 {
            return Err("troppi tentativi falliti".into());
        }
        thread::sleep(Duration::from_secs(2));
    }
}

fn cmd_check(args: &[String]) -> Result<(), Box<dyn Error>> {
    let opts = Options::parse(args)?;
    let cfg = Config::load(Path::new(opts.require("config")?))?;
    cfg.validate()?;
    let results = lockdown::run_all(&cfg);
    let ok = lockdown::print_report(&results);
    if ok {
        println!("Tutti i controlli sono superati.");
        Ok(())
    } else {
        Err("alcuni controlli sono falliti".into())
    }
}

fn cmd_hash_password(args: &[String]) -> Result<(), Box<dyn Error>> {
    let opts = Options::parse(args)?;
    let iterations: u32 = match opts.get("iterations") {
        Some(v) => v.parse()?,
        None => crypto::DEFAULT_ITERATIONS,
    };
    let password = if opts.get("stdin").is_some() {
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        line.trim_end().to_string()
    } else {
        let first = read_password("Password: ")?;
        let second = read_password("Ripeti la password: ")?;
        if first != second {
            return Err("le password non coincidono".into());
        }
        first
    };
    if password.chars().count() < 8 {
        return Err("la password deve avere almeno 8 caratteri".into());
    }
    let hash = PasswordHash::new(&password, iterations)?;
    println!("{}", hash);
    Ok(())
}

fn cmd_gen_config(args: &[String]) -> Result<(), Box<dyn Error>> {
    let opts = Options::parse(args)?;
    let start_url = opts.require("start-url")?;
    let allowed = opts.all("allowed");
    if allowed.is_empty() {
        return Err("serve almeno un --allowed".into());
    }
    let hash = opts.get("password-hash").unwrap_or(PASSWORD_PLACEHOLDER);

    println!("# Configurazione della sessione kiosk.");
    println!("# Generata da: kiosk-session gen-config");
    println!("# Formato e chiavi: vedi README.md");
    println!();
    println!("session.name = \"kiosk\"");
    println!("start_url = \"{}\"", eventlog::json_escape(start_url));
    for pattern in &allowed {
        println!("allowed_url = \"{}\"", eventlog::json_escape(pattern));
    }
    for pattern in opts.all("blocked") {
        println!("blocked_url = \"{}\"", eventlog::json_escape(pattern));
    }
    println!("# Tutto ciò che non corrisponde ad allowed_url è bloccato.");
    println!("quit_password_hash = \"{}\"", hash);
    println!();
    println!("# Browser in modalità chiosco. {{start_url}} e {{proxy_port}} sono sostituiti");
    println!("# dalla sessione; gli argomenti sono separati da spazi.");
    println!("browser.command = \"/usr/bin/chromium\"");
    println!(
        "browser.args = \"--kiosk --app={{start_url}} --proxy-server=http://127.0.0.1:{{proxy_port}} \
         --disable-quic --no-first-run --no-default-browser-check --user-data-dir=/var/lib/kiosk/chromium\""
    );
    println!();
    println!("# Compositor Wayland che mostra un solo client a tutto schermo.");
    println!("# {{browser}} è sostituito dal comando del browser. Lasciare vuoto per non usarlo.");
    println!("compositor.command = \"/usr/bin/cage\"");
    println!("compositor.args = \"-- {{browser}}\"");
    println!();
    println!("# Termina gli altri processi dell'utente all'avvio.");
    println!("# ATTENZIONE: attivare solo con un utente dedicato (non su un desktop in uso).");
    println!("lockdown.kill_other_processes = true");
    println!("# Non avviare la sessione se i controlli di sistema falliscono.");
    println!("lockdown.require_checks = true");
    println!();
    println!("# Riavvii del motore dopo un'uscita anomala (0 = illimitati).");
    println!("restart.max_attempts = 5");
    println!("restart.delay_seconds = 2");
    println!();
    println!("admin.socket = \"{}\"", DEFAULT_ADMIN_SOCKET);
    println!("log.path = \"{}\"", DEFAULT_LOG_PATH);
    Ok(())
}

/// Varianti di una regola di consenso per le policy di Chromium: una regola
/// senza percorso viene ripetuta con `/*`, altrimenti l'URL iniziale senza
/// slash finale non corrisponderebbe.
fn policy_variants(pattern: &str) -> Vec<String> {
    let mut out = vec![pattern.to_string()];
    if let Some(rest) = pattern.split_once("://").map(|(_, r)| r) {
        if !rest.contains('/') {
            out.push(format!("{}/*", pattern));
        }
    }
    out
}

fn cmd_render_policies(args: &[String]) -> Result<(), Box<dyn Error>> {
    let opts = Options::parse(args)?;
    let cfg = Config::load(Path::new(opts.require("config")?))?;
    cfg.validate()?;

    let mut allow: Vec<String> = Vec::new();
    for pattern in cfg.get_all("allowed_url") {
        for variant in policy_variants(pattern) {
            allow.push(variant);
        }
    }

    let mut out = String::from("{\n");
    out.push_str("  \"URLBlocklist\": [\"*\"],\n");
    out.push_str("  \"URLAllowlist\": [\n");
    for (i, pattern) in allow.iter().enumerate() {
        let comma = if i + 1 < allow.len() { "," } else { "" };
        out.push_str(&format!(
            "    \"{}\"{}\n",
            eventlog::json_escape(pattern),
            comma
        ));
    }
    out.push_str("  ],\n");
    out.push_str("  \"DeveloperToolsAvailability\": 2,\n");
    out.push_str("  \"IncognitoModeAvailability\": 1,\n");
    out.push_str("  \"BrowserSignin\": 0,\n");
    out.push_str("  \"PasswordManagerEnabled\": false,\n");
    out.push_str("  \"SyncDisabled\": true,\n");
    out.push_str("  \"DefaultBrowserSettingEnabled\": false\n");
    out.push_str("}\n");
    print!("{}", out);
    Ok(())
}

// Struttura `termios` di glibc: include le velocità della linea.
#[cfg(target_env = "gnu")]
mod termios {
    #[derive(Clone, Copy)]
    #[repr(C)]
    pub struct Termios {
        pub c_iflag: u32,
        pub c_oflag: u32,
        pub c_cflag: u32,
        pub c_lflag: u32,
        pub c_line: u8,
        pub c_cc: [u8; 32],
        pub c_ispeed: u32,
        pub c_ospeed: u32,
    }

    pub const ECHO: u32 = 0o10;
    pub const TCSANOW: i32 = 0;
    pub const STDIN_FD: i32 = 0;

    extern "C" {
        pub fn tcgetattr(fd: i32, termios_p: *mut Termios) -> i32;
        pub fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const Termios) -> i32;
    }
}

// Struttura `termios` di musl: senza le velocità della linea.
#[cfg(target_env = "musl")]
mod termios {
    #[derive(Clone, Copy)]
    #[repr(C)]
    pub struct Termios {
        pub c_iflag: u32,
        pub c_oflag: u32,
        pub c_cflag: u32,
        pub c_lflag: u32,
        pub c_line: u8,
        pub c_cc: [u8; 32],
    }

    pub const ECHO: u32 = 0o10;
    pub const TCSANOW: i32 = 0;
    pub const STDIN_FD: i32 = 0;

    extern "C" {
        pub fn tcgetattr(fd: i32, termios_p: *mut Termios) -> i32;
        pub fn tcsetattr(fd: i32, optional_actions: i32, termios_p: *const Termios) -> i32;
    }
}

/// Legge una password dal terminale senza mostrare i caratteri digitati.
fn read_password(prompt: &str) -> io::Result<String> {
    print!("{}", prompt);
    io::stdout().flush()?;

    #[cfg(any(target_env = "gnu", target_env = "musl"))]
    let saved = {
        let mut raw = std::mem::MaybeUninit::<termios::Termios>::zeroed();
        // SAFETY: tcgetattr riempie la struttura; tutti i campi sono interi,
        // quindi la rappresentazione a zero è valida.
        let rc = unsafe { termios::tcgetattr(termios::STDIN_FD, raw.as_mut_ptr()) };
        if rc == 0 {
            let mut current = unsafe { raw.assume_init() };
            let saved = current;
            current.c_lflag &= !termios::ECHO;
            // SAFETY: puntatore valido a una struttura Termios inizializzata.
            unsafe {
                termios::tcsetattr(termios::STDIN_FD, termios::TCSANOW, &current);
            }
            Some(saved)
        } else {
            None
        }
    };

    let mut line = String::new();
    let read = io::stdin().lock().read_line(&mut line)?;

    #[cfg(any(target_env = "gnu", target_env = "musl"))]
    if let Some(saved) = saved {
        // SAFETY: puntatore valido a una struttura Termios inizializzata.
        unsafe {
            termios::tcsetattr(termios::STDIN_FD, termios::TCSANOW, &saved);
        }
    }

    println!();
    if read == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "fine dell'input",
        ));
    }
    Ok(line.trim_end().to_string())
}
