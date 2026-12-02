//! Controlli di sicurezza del sistema ("doctor").
//!
//! Il chiosco si affida a systemd per impedire l'accesso ad altre sessioni:
//! le console virtuali sono mascherate, Ctrl+Alt+Del è disattivato e SysRq
//! è spento. Questi controlli verificano che la macchina sia configurata
//! come previsto. Sono solo letture: non modificano il sistema.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::config::Config;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail(String),
    Unknown(String),
}

#[derive(Debug, Clone)]
pub struct CheckResult {
    pub name: String,
    pub status: Status,
}

extern "C" {
    fn geteuid() -> u32;
}

fn current_euid() -> u32 {
    // SAFETY: geteuid() non ha effetti collaterali.
    unsafe { geteuid() }
}

/// Un'unità systemd è mascherata se il suo file è un collegamento a /dev/null.
fn check_masked(unit: &str) -> CheckResult {
    let name = format!("unità {} mascherata", unit);
    let mut status = Status::Fail(format!(
        "/etc/systemd/system/{} non è mascherata (eseguire deploy/install.sh)",
        unit
    ));
    for dir in ["/etc/systemd/system", "/run/systemd/system"] {
        let path = format!("{}/{}", dir, unit);
        if let Ok(target) = fs::read_link(&path) {
            if target.as_path() == Path::new("/dev/null") {
                status = Status::Pass;
            } else {
                status = Status::Fail(format!("{} punta a {}", path, target.display()));
            }
            break;
        }
    }
    CheckResult { name, status }
}

fn check_sysrq() -> CheckResult {
    let name = "kernel.sysrq = 0".to_string();
    let status = match fs::read_to_string("/proc/sys/kernel/sysrq") {
        Ok(v) if v.trim() == "0" => Status::Pass,
        Ok(v) => Status::Fail(format!("kernel.sysrq = {} (atteso 0)", v.trim())),
        Err(e) => Status::Unknown(format!("impossibile leggere /proc/sys/kernel/sysrq: {}", e)),
    };
    CheckResult { name, status }
}

fn check_logind_nautovts() -> CheckResult {
    let name = "logind NAutoVTs=0".to_string();
    let mut readable = false;
    let mut found = false;
    for path in [
        "/etc/systemd/logind.conf.d/10-kiosk.conf",
        "/etc/systemd/logind.conf",
    ] {
        if let Ok(text) = fs::read_to_string(path) {
            readable = true;
            for line in text.lines() {
                let line = line.trim();
                if line.starts_with('#') || line.starts_with(';') {
                    continue;
                }
                if let Some((key, value)) = line.split_once('=') {
                    if key.trim() == "NAutoVTs" && value.trim() == "0" {
                        found = true;
                    }
                }
            }
        }
    }
    let status = if found {
        Status::Pass
    } else if readable {
        Status::Fail(
            "NAutoVTs=0 non trovato in /etc/systemd/logind.conf.d/10-kiosk.conf".to_string(),
        )
    } else {
        Status::Unknown("file di configurazione di logind non leggibili".to_string())
    };
    CheckResult { name, status }
}

fn check_not_root() -> CheckResult {
    let name = "sessione eseguita come utente non root".to_string();
    let status = if current_euid() == 0 {
        Status::Fail("il servizio gira come root: impostare User=kiosk".to_string())
    } else {
        Status::Pass
    };
    CheckResult { name, status }
}

fn check_runtime_dir() -> CheckResult {
    let name = "XDG_RUNTIME_DIR presente".to_string();
    let path = format!("/run/user/{}", current_euid());
    let status = if Path::new(&path).is_dir() {
        Status::Pass
    } else {
        // Non è un errore: logind crea la directory all'avvio della sessione.
        Status::Unknown(format!(
            "{} non esiste ancora (viene creata da logind con PAMName=login)",
            path
        ))
    };
    CheckResult { name, status }
}

fn check_service_enabled(unit: &str) -> CheckResult {
    let name = format!("unità {} abilitata", unit);
    let status = match Command::new("systemctl").args(["is-enabled", unit]).output() {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if out.status.success() && (text == "enabled" || text == "enabled-runtime") {
                Status::Pass
            } else if text.is_empty() {
                Status::Fail("stato sconosciuto".to_string())
            } else {
                Status::Fail(format!("stato: {}", text))
            }
        }
        Err(e) => Status::Unknown(format!("systemctl non disponibile: {}", e)),
    };
    CheckResult { name, status }
}

fn check_integrity(cfg: &Config) -> CheckResult {
    let name = "integrità dell'eseguibile".to_string();
    let expected = match cfg.get_str("integrity.expected_sha256") {
        Some(v) => v,
        None => {
            return CheckResult {
                name,
                status: Status::Unknown("integrity.expected_sha256 non configurato".to_string()),
            }
        }
    };
    let status = match crate::integrity::current_executable_sha256() {
        Ok(actual) if actual.eq_ignore_ascii_case(expected) => Status::Pass,
        Ok(actual) => Status::Fail(format!("SHA-256 atteso {}, trovato {}", expected, actual)),
        Err(e) => Status::Unknown(format!("impossibile calcolare l'hash: {}", e)),
    };
    CheckResult { name, status }
}

/// Esegue tutti i controlli.
pub fn run_all(cfg: &Config) -> Vec<CheckResult> {
    let mut out = Vec::new();
    out.push(check_masked("getty@tty1.service"));
    for n in 2..=6 {
        out.push(check_masked(&format!("getty@tty{}.service", n)));
    }
    out.push(check_masked("ctrl-alt-del.target"));
    out.push(check_sysrq());
    out.push(check_logind_nautovts());
    out.push(check_not_root());
    out.push(check_runtime_dir());
    out.push(check_service_enabled("kiosk-session.service"));
    out.push(check_integrity(cfg));
    out
}

/// `true` se almeno un controllo è fallito.
pub fn has_failures(results: &[CheckResult]) -> bool {
    results
        .iter()
        .any(|r| matches!(r.status, Status::Fail(_)))
}

/// `true` se almeno un controllo non ha potuto essere verificato.
pub fn has_unknowns(results: &[CheckResult]) -> bool {
    results
        .iter()
        .any(|r| matches!(r.status, Status::Unknown(_)))
}

/// Stampa il rapporto; restituisce `true` se non ci sono fallimenti.
pub fn print_report(results: &[CheckResult]) -> bool {
    let mut ok = true;
    for r in results {
        match &r.status {
            Status::Pass => println!("[ OK ] {}", r.name),
            Status::Fail(message) => {
                ok = false;
                println!("[FAIL] {}: {}", r.name, message);
            }
            Status::Unknown(message) => println!("[ ?? ] {}: {}", r.name, message),
        }
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_failures_and_unknowns() {
        let results = vec![
            CheckResult {
                name: "a".to_string(),
                status: Status::Pass,
            },
            CheckResult {
                name: "b".to_string(),
                status: Status::Fail("motivo".to_string()),
            },
            CheckResult {
                name: "c".to_string(),
                status: Status::Unknown("motivo".to_string()),
            },
        ];
        assert!(has_failures(&results));
        assert!(has_unknowns(&results));
        assert!(!has_failures(&results[..1]));
        assert!(!has_unknowns(&results[..1]));
    }
}
