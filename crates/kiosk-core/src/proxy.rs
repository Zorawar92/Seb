//! Proxy HTTP/CONNECT locale che applica la politica sugli URL.
//!
//! Il proxy è in ascolto solo su 127.0.0.1 e viene passato al browser con
//! `--proxy-server`. Per le richieste HTTPS vede solo `CONNECT host:porta`,
//! quindi può filtrare l'host ma non il percorso; per l'HTTP in chiaro vede
//! l'URL completo. Non esegue alcuna decifrazione del traffico (niente MITM).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::eventlog::{EventLog, Value};
use crate::policy::UrlPolicy;

/// Corpo massimo accettato per una richiesta HTTP in chiaro (64 MiB).
const MAX_BODY: usize = 64 * 1024 * 1024;

#[derive(Clone)]
pub struct ProxyConfig {
    pub policy: UrlPolicy,
    pub log: Arc<EventLog>,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
}

/// Handle del proxy in esecuzione.
pub struct ProxyHandle {
    port: u16,
    shutdown: Arc<AtomicBool>,
}

impl ProxyHandle {
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Ferma il ciclo di accettazione. Le connessioni già attive continuano.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        // Sblocca accept() con una connessione fittizia.
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

/// Avvia il proxy su una porta effimera di 127.0.0.1.
pub fn start(cfg: ProxyConfig) -> std::io::Result<ProxyHandle> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let port = listener.local_addr()?.port();
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&shutdown);
    let handle = ProxyHandle { port, shutdown };

    thread::Builder::new()
        .name("kiosk-proxy".to_string())
        .spawn(move || {
            for stream in listener.incoming() {
                if flag.load(Ordering::SeqCst) {
                    break;
                }
                match stream {
                    Ok(stream) => {
                        let cfg = cfg.clone();
                        let _ = thread::Builder::new()
                            .name("kiosk-proxy-conn".to_string())
                            .spawn(move || {
                                if let Err(e) = handle_client(stream, &cfg) {
                                    cfg.log.log(
                                        "proxy_error",
                                        &[("error", Value::Str(&e.to_string()))],
                                    );
                                }
                            });
                    }
                    Err(_) => break,
                }
            }
        })?;
    Ok(handle)
}

/// Legge una riga lunga al massimo `limit` byte; `None` a EOF.
fn read_line_limited<R: BufRead>(reader: &mut R, limit: usize) -> std::io::Result<Option<String>> {
    let mut line = String::new();
    let n = reader.by_ref().take(limit as u64).read_line(&mut line)?;
    if n == 0 {
        return Ok(None);
    }
    if !line.ends_with('\n') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "riga troppo lunga o incompleta",
        ));
    }
    Ok(Some(line))
}

fn handle_client(stream: TcpStream, cfg: &ProxyConfig) -> std::io::Result<()> {
    stream.set_read_timeout(Some(cfg.io_timeout))?;
    stream.set_write_timeout(Some(cfg.io_timeout))?;
    let mut reader = BufReader::new(stream.try_clone()?);

    let request_line = match read_line_limited(&mut reader, 8192)? {
        Some(line) => line.trim_end().to_string(),
        None => return Ok(()),
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let target = parts.next().unwrap_or("").to_string();
    if method.is_empty() || target.is_empty() {
        return Ok(());
    }

    let mut headers: Vec<String> = Vec::new();
    let mut total = 0usize;
    loop {
        let line = match read_line_limited(&mut reader, 8192)? {
            Some(line) => line,
            None => break,
        };
        let line = line.trim_end().to_string();
        if line.is_empty() {
            break;
        }
        total += line.len();
        if headers.len() >= 128 || total > 64 * 1024 {
            return Ok(());
        }
        headers.push(line);
    }

    if method == "CONNECT" {
        handle_connect(stream, reader, &target, cfg)
    } else {
        handle_http(stream, reader, &method, &target, &headers, cfg)
    }
}

fn invalid_target(target: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("target non valido: {}", target),
    )
}

/// Separa `host:porta`; per IPv6 accetta la forma `[::1]:443`.
fn split_host_port(target: &str, default_port: u16) -> std::io::Result<(String, u16)> {
    if let Some(rest) = target.strip_prefix('[') {
        let end = rest.find(']').ok_or_else(|| invalid_target(target))?;
        let host = rest[..end].to_string();
        let after = &rest[end + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| invalid_target(target))?,
            None => default_port,
        };
        return Ok((host, port));
    }
    match target.rsplit_once(':') {
        Some((host, port)) => {
            let port = port.parse::<u16>().map_err(|_| invalid_target(target))?;
            if host.is_empty() {
                return Err(invalid_target(target));
            }
            Ok((host.to_string(), port))
        }
        None => Ok((target.to_string(), default_port)),
    }
}

/// Autorità da usare nell'URL per il controllo di politica.
fn authority_for_url(host: &str, port: u16, default_port: u16) -> String {
    let h = if host.contains(':') && !host.starts_with('[') {
        format!("[{}]", host)
    } else {
        host.to_string()
    };
    if port == default_port {
        h
    } else {
        format!("{}:{}", h, port)
    }
}

fn connect(host: &str, port: u16, timeout: Duration) -> std::io::Result<TcpStream> {
    let mut last_error: Option<std::io::Error> = None;
    for addr in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_error = Some(e),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "nessun indirizzo risolto")
    }))
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn deny(client: &TcpStream, reason: &str) -> std::io::Result<()> {
    let body = format!(
        "<!doctype html><meta charset=utf-8><title>Bloccato</title>\
         <h1>Accesso bloccato</h1><p>{}</p>",
        html_escape(reason)
    );
    let mut out = client;
    write!(
        out,
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

fn log_decision(cfg: &ProxyConfig, method: &str, url: &str, allowed: bool, reason: &str) {
    cfg.log.log(
        "proxy_request",
        &[
            ("method", Value::Str(method)),
            ("url", Value::Str(url)),
            ("allowed", Value::Bool(allowed)),
            ("reason", Value::Str(reason)),
        ],
    );
}

fn handle_connect(
    client: TcpStream,
    reader: BufReader<TcpStream>,
    target: &str,
    cfg: &ProxyConfig,
) -> std::io::Result<()> {
    let (host, port) = split_host_port(target, 443)?;
    let url = format!("https://{}/", authority_for_url(&host, port, 443));
    let decision = cfg.policy.decide(&url);
    log_decision(
        cfg,
        "CONNECT",
        &url,
        decision.is_allowed(),
        decision.reason(),
    );
    if !decision.is_allowed() {
        return deny(&client, decision.reason());
    }

    let mut upstream = connect(&host, port, cfg.connect_timeout)?;
    {
        let mut out = &client;
        out.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    }
    // Dati già nel buffer del client (per esempio il ClientHello TLS arrivato
    // insieme alla richiesta CONNECT).
    let buffered = reader.buffer().to_vec();
    if !buffered.is_empty() {
        upstream.write_all(&buffered)?;
    }
    // Il tunnel non ha timeout di inattività.
    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = upstream.set_read_timeout(None);
    let _ = upstream.set_write_timeout(None);
    relay(client, upstream)
}

fn handle_http(
    client: TcpStream,
    mut reader: BufReader<TcpStream>,
    method: &str,
    target: &str,
    headers: &[String],
    cfg: &ProxyConfig,
) -> std::io::Result<()> {
    let (scheme, rest) = match target.split_once("://") {
        Some(parts) => parts,
        None => {
            deny(&client, "richiesta non in forma assoluta")?;
            return Ok(());
        }
    };
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => {
            deny(&client, "schema non supportato")?;
            return Ok(());
        }
    };

    let mut end = rest.len();
    for c in ['/', '?', '#'] {
        if let Some(i) = rest.find(c) {
            if i < end {
                end = i;
            }
        }
    }
    let authority = &rest[..end];
    if authority.is_empty() {
        deny(&client, "autorità mancante")?;
        return Ok(());
    }
    let mut path_and_query = if end < rest.len() { &rest[end..] } else { "/" };
    if let Some(i) = path_and_query.find('#') {
        path_and_query = &path_and_query[..i];
    }

    let decision = cfg.policy.decide(target);
    log_decision(
        cfg,
        method,
        target,
        decision.is_allowed(),
        decision.reason(),
    );
    if !decision.is_allowed() {
        return deny(&client, decision.reason());
    }

    let mut content_length = 0usize;
    for header in headers {
        let lower = header.to_ascii_lowercase();
        if lower.starts_with("transfer-encoding:") {
            deny(&client, "Transfer-Encoding non supportato dal proxy")?;
            return Ok(());
        }
        if let Some(value) = lower.strip_prefix("content-length:") {
            content_length = value.trim().parse().unwrap_or(0);
        }
    }
    if content_length > MAX_BODY {
        deny(&client, "corpo della richiesta troppo grande")?;
        return Ok(());
    }

    let (host, port) = split_host_port(authority, default_port)?;
    let mut upstream = connect(&host, port, cfg.connect_timeout)?;

    let mut request = Vec::with_capacity(1024);
    request.extend_from_slice(format!("{} {} HTTP/1.1\r\n", method, path_and_query).as_bytes());
    for header in headers {
        let lower = header.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:") || lower.starts_with("connection:") {
            continue;
        }
        request.extend_from_slice(header.as_bytes());
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"Connection: close\r\n\r\n");
    upstream.write_all(&request)?;

    if content_length > 0 {
        let mut body = vec![0u8; content_length];
        reader.read_exact(&mut body)?;
        upstream.write_all(&body)?;
    }
    upstream.flush()?;

    // Inoltra la risposta fino a EOF (l'origine chiude per Connection: close).
    let mut out = &client;
    let mut buf = [0u8; 16 * 1024];
    loop {
        match upstream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = out.flush();
    let _ = client.shutdown(Shutdown::Both);
    Ok(())
}

fn relay(client: TcpStream, upstream: TcpStream) -> std::io::Result<()> {
    let client_reader = client.try_clone()?;
    let upstream_writer = upstream.try_clone()?;
    let forward = thread::spawn(move || copy_half(client_reader, upstream_writer));
    let _ = copy_half(upstream, client);
    let _ = forward.join();
    Ok(())
}

fn copy_half(mut reader: TcpStream, mut writer: TcpStream) {
    let mut buf = [0u8; 16 * 1024];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if writer.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = writer.shutdown(Shutdown::Write);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Server HTTP di prova: risponde 200 a ogni richiesta.
    fn spawn_origin() -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        port
    }

    fn request_via_proxy(port: u16, request: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = stream.read_to_string(&mut out);
        out
    }

    fn config(policy: UrlPolicy) -> ProxyConfig {
        ProxyConfig {
            policy,
            log: Arc::new(EventLog::to_stdout()),
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(5),
        }
    }

    #[test]
    fn allows_and_blocks_http() {
        let origin = spawn_origin();
        let policy = UrlPolicy::new(
            vec!["http://127.0.0.1:*/*".to_string()],
            vec!["http://127.0.0.1:*/segreto*".to_string()],
        );
        let handle = start(config(policy)).unwrap();

        let ok = request_via_proxy(
            handle.port(),
            &format!(
                "GET http://127.0.0.1:{}/p HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                origin
            ),
        );
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "risposta: {}", ok);
        assert!(ok.ends_with("ok"), "risposta: {}", ok);

        let blocked = request_via_proxy(
            handle.port(),
            &format!(
                "GET http://127.0.0.1:{}/segreto HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                origin
            ),
        );
        assert!(blocked.starts_with("HTTP/1.1 403"), "risposta: {}", blocked);

        let other = request_via_proxy(
            handle.port(),
            "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
        );
        assert!(other.starts_with("HTTP/1.1 403"), "risposta: {}", other);

        handle.shutdown();
    }

    #[test]
    fn connect_tunnel_is_filtered() {
        let origin = spawn_origin();
        let policy = UrlPolicy::new(vec!["https://127.0.0.1:*/*".to_string()], vec![]);
        let handle = start(config(policy)).unwrap();

        let mut stream = TcpStream::connect(("127.0.0.1", handle.port())).unwrap();
        stream
            .write_all(
                format!(
                    "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                    origin
                )
                .as_bytes(),
            )
            .unwrap();
        let mut head = [0u8; 256];
        let n = stream.read(&mut head).unwrap();
        let head = String::from_utf8_lossy(&head[..n]).to_string();
        assert!(head.starts_with("HTTP/1.1 200"), "risposta: {}", head);

        // Una richiesta attraverso il tunnel arriva all'origine.
        stream.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let mut rest = String::new();
        let _ = stream.read_to_string(&mut rest);
        assert!(rest.contains("200 OK"), "risposta: {}", rest);

        // Un host non consentito viene rifiutato.
        let mut denied = TcpStream::connect(("127.0.0.1", handle.port())).unwrap();
        denied
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
            .unwrap();
        let mut denied_head = [0u8; 256];
        let n = denied.read(&mut denied_head).unwrap();
        let denied_head = String::from_utf8_lossy(&denied_head[..n]).to_string();
        assert!(
            denied_head.starts_with("HTTP/1.1 403"),
            "risposta: {}",
            denied_head
        );

        handle.shutdown();
    }

    #[test]
    fn parses_host_and_port() {
        assert_eq!(
            split_host_port("example.com:8443", 443).unwrap(),
            ("example.com".to_string(), 8443)
        );
        assert_eq!(
            split_host_port("example.com", 443).unwrap(),
            ("example.com".to_string(), 443)
        );
        assert_eq!(
            split_host_port("[::1]:8443", 443).unwrap(),
            ("::1".to_string(), 8443)
        );
        assert!(split_host_port("example.com:non-numero", 443).is_err());
        assert!(split_host_port(":443", 443).is_err());
    }

    #[test]
    fn builds_authority_for_policy_check() {
        assert_eq!(authority_for_url("example.com", 443, 443), "example.com");
        assert_eq!(
            authority_for_url("example.com", 8443, 443),
            "example.com:8443"
        );
        assert_eq!(authority_for_url("::1", 443, 443), "[::1]");
    }
}
