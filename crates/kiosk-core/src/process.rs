//! Scansione e terminazione dei processi dell'utente tramite `/proc`.

use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use crate::eventlog::{EventLog, Value};

extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

const SIGTERM: i32 = 15;
const SIGKILL: i32 = 9;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub comm: String,
    pub cmdline: Vec<String>,
}

/// Tutti i processi visibili.
pub fn list_processes() -> Vec<ProcInfo> {
    let mut out = Vec::new();
    let entries = match fs::read_dir("/proc") {
        Ok(entries) => entries,
        Err(_) => return out,
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = match name.to_str() {
            Some(s) => s,
            None => continue,
        };
        let pid: u32 = match name.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        if let Some(info) = read_proc(pid) {
            out.push(info);
        }
    }
    out
}

/// Informazioni su un processo; `None` se non esiste o non è leggibile.
pub fn read_proc(pid: u32) -> Option<ProcInfo> {
    let base = PathBuf::from(format!("/proc/{}", pid));
    let status = fs::read_to_string(base.join("status")).ok()?;
    let mut comm = String::new();
    let mut ppid: Option<u32> = None;
    let mut uid: Option<u32> = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Name:") {
            comm = rest.trim().to_string();
        } else if let Some(rest) = line.strip_prefix("PPid:") {
            ppid = rest.trim().parse().ok();
        } else if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        }
    }
    let cmdline = match fs::read(base.join("cmdline")) {
        Ok(bytes) => bytes
            .split(|b| *b == 0)
            .filter(|part| !part.is_empty())
            .map(|part| String::from_utf8_lossy(part).into_owned())
            .collect(),
        Err(_) => Vec::new(),
    };
    Some(ProcInfo {
        pid,
        ppid: ppid?,
        uid: uid?,
        comm,
        cmdline,
    })
}

/// Invia un segnale a un processo; `true` se il segnale è stato inviato.
pub fn signal(pid: u32, sig: i32) -> bool {
    // SAFETY: kill() è una chiamata di sistema che non tocca la memoria del
    // processo chiamante; un PID non valido restituisce semplicemente un errore.
    unsafe { kill(pid as i32, sig) == 0 }
}

/// UID effettivo del processo corrente.
pub fn current_uid() -> u32 {
    match read_proc(std::process::id()) {
        Some(info) => info.uid,
        None => u32::MAX,
    }
}

/// Termina tutti i processi dell'utente corrente tranne quelli in `keep`,
/// il processo corrente e il PID 1. Invia prima SIGTERM, poi SIGKILL dopo
/// `grace`. Restituisce il numero di processi presi di mira.
pub fn terminate_others(keep: &[u32], grace: Duration, log: &EventLog) -> usize {
    let my_uid = current_uid();
    let my_pid = std::process::id();
    let targets: Vec<ProcInfo> = list_processes()
        .into_iter()
        .filter(|p| {
            p.uid == my_uid && p.pid != my_pid && p.pid != 1 && !keep.contains(&p.pid)
        })
        .collect();
    if targets.is_empty() {
        return 0;
    }
    for p in &targets {
        log.log(
            "process_terminate",
            &[
                ("pid", Value::Int(p.pid as i64)),
                ("name", Value::Str(&p.comm)),
            ],
        );
        signal(p.pid, SIGTERM);
    }
    thread::sleep(grace);
    let mut killed = 0usize;
    for p in &targets {
        if read_proc(p.pid).is_some() && signal(p.pid, SIGKILL) {
            killed += 1;
        }
    }
    log.log(
        "process_cleanup_done",
        &[
            ("targets", Value::Int(targets.len() as i64)),
            ("killed", Value::Int(killed as i64)),
        ],
    );
    targets.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_own_process() {
        let me = read_proc(std::process::id()).expect("processo corrente leggibile da /proc");
        assert_eq!(me.pid, std::process::id());
        assert!(!me.comm.is_empty());
        assert_eq!(me.uid, current_uid());
        assert!(list_processes().iter().any(|p| p.pid == me.pid));
    }

    #[test]
    fn missing_process_is_none() {
        // Il PID massimo non può esistere.
        assert!(read_proc(u32::MAX).is_none());
    }
}
