//! Socket di amministrazione per l'uscita con password.
//!
//! La sessione espone un socket Unix (modalità 0600, di proprietà dell'utente
//! del chiosco). Un client invia `QUIT <password>\n`; la sessione verifica la
//! password e risponde `OK\n` oppure `ERR <motivo>\n`. Il socket è raggiungibile
//! solo dall'utente del chiosco e da root.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::eventlog::{EventLog, Value};

pub struct AdminServer {
    listener: UnixListener,
    path: PathBuf,
    quit_requested: Arc<AtomicBool>,
}

impl AdminServer {
    /// Crea il socket. `quit_requested` viene impostato a `true` quando la
    /// password corretta viene ricevuta.
    pub fn bind(path: &Path, quit_requested: Arc<AtomicBool>) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(AdminServer {
            listener,
            path: path.to_path_buf(),
            quit_requested,
        })
    }

    /// Accetta connessioni finché non riceve la password corretta.
    /// `verify` riceve la password e restituisce `true` se è corretta.
    pub fn run(self, verify: impl Fn(&str) -> bool + Send + Sync + 'static, log: Arc<EventLog>) {
        for stream in self.listener.incoming() {
            let stream = match stream {
                Ok(s) => s,
                Err(e) => {
                    log.log(
                        "admin_accept_error",
                        &[("error", Value::Str(&e.to_string()))],
                    );
                    break;
                }
            };
            match handle_request(stream, &verify) {
                Ok(true) => {
                    log.log("admin_quit_accepted", &[]);
                    self.quit_requested.store(true, Ordering::SeqCst);
                    break;
                }
                Ok(false) => log.log("admin_quit_rejected", &[]),
                Err(e) => log.log(
                    "admin_request_error",
                    &[("error", Value::Str(&e.to_string()))],
                ),
            }
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

fn handle_request(stream: UnixStream, verify: &impl Fn(&str) -> bool) -> std::io::Result<bool> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(false);
    }
    let line = line.trim_end();
    let password = match line.strip_prefix("QUIT ") {
        Some(p) => p,
        None => {
            let mut out = &stream;
            out.write_all(&b"ERR formato\n"[..])?;
            return Ok(false);
        }
    };
    let ok = verify(password);
    let reply: &[u8] = if ok { &b"OK\n"[..] } else { &b"ERR password\n"[..] };
    let mut out = &stream;
    out.write_all(reply)?;
    Ok(ok)
}

/// Invia una richiesta di uscita alla sessione; `true` se la password è
/// stata accettata.
pub fn send_quit(socket: &Path, password: &str) -> std::io::Result<bool> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    stream.write_all(format!("QUIT {}\n", password).as_bytes())?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    Ok(line.trim_end() == "OK")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_correct_password_and_rejects_others() {
        let path = std::env::temp_dir().join(format!("kiosk-admin-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let quit = Arc::new(AtomicBool::new(false));
        let server = AdminServer::bind(&path, Arc::clone(&quit)).unwrap();
        let handle = std::thread::spawn(move || {
            server.run(|p| p == "segreta", Arc::new(EventLog::to_stdout()));
        });

        assert!(!send_quit(&path, "sbagliata").unwrap());
        assert!(!quit.load(Ordering::SeqCst));
        assert!(send_quit(&path, "segreta").unwrap());
        handle.join().unwrap();
        assert!(quit.load(Ordering::SeqCst));
        assert!(!path.exists());
    }
}
