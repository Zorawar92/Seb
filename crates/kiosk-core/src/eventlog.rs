//! Log strutturato degli eventi, in formato JSON Lines.

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Valore di un campo del log.
#[derive(Debug, Clone, Copy)]
pub enum Value<'a> {
    Str(&'a str),
    Int(i64),
    Bool(bool),
}

/// Scrive un evento per riga, in JSON. È thread-safe.
pub struct EventLog {
    sink: Option<Mutex<BufWriter<File>>>,
}

impl EventLog {
    /// Log su standard output.
    pub fn to_stdout() -> Self {
        EventLog { sink: None }
    }

    /// Log su file, in append. Crea le directory mancanti.
    pub fn open(path: &Path) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(EventLog {
            sink: Some(Mutex::new(BufWriter::new(file))),
        })
    }

    /// Registra un evento con i suoi campi.
    pub fn log(&self, event: &str, fields: &[(&str, Value<'_>)]) {
        let mut line = String::with_capacity(160);
        line.push('{');
        line.push_str("\"ts\":\"");
        line.push_str(&now_rfc3339());
        line.push_str("\",\"event\":\"");
        json_escape_into(&mut line, event);
        line.push('"');
        for (key, value) in fields {
            line.push_str(",\"");
            json_escape_into(&mut line, key);
            line.push_str("\":");
            match value {
                Value::Str(s) => {
                    line.push('"');
                    json_escape_into(&mut line, s);
                    line.push('"');
                }
                Value::Int(i) => line.push_str(&i.to_string()),
                Value::Bool(b) => line.push_str(if *b { "true" } else { "false" }),
            }
        }
        line.push_str("}\n");

        match &self.sink {
            Some(mutex) => {
                if let Ok(mut writer) = mutex.lock() {
                    let _ = writer.write_all(line.as_bytes());
                    let _ = writer.flush();
                }
            }
            None => {
                let stdout = std::io::stdout();
                let mut handle = stdout.lock();
                let _ = handle.write_all(line.as_bytes());
                let _ = handle.flush();
            }
        }
    }
}

/// Aggiunge a `out` la versione di `s` con i caratteri speciali JSON escapati.
pub fn json_escape_into(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
}

/// Versione di `s` con i caratteri speciali JSON escapati.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    json_escape_into(&mut out, s);
    out
}

/// Data e ora correnti in RFC 3339 (UTC).
pub fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    format_rfc3339(secs)
}

/// Converte i secondi dall'epoca Unix in RFC 3339 (UTC).
pub fn format_rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year,
        month,
        day,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Giorni dall'epoca Unix -> (anno, mese, giorno). Algoritmo di H. Hinnant.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_timestamps() {
        assert_eq!(format_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(format_rfc3339(946_684_800), "2000-01-01T00:00:00Z");
    }

    #[test]
    fn escapes_json_strings() {
        assert_eq!(json_escape("a\"b\\c"), "a\\\"b\\\\c");
        assert_eq!(json_escape("riga\nnuova\ttab"), "riga\\nnuova\\ttab");
        assert_eq!(json_escape("ctrl\u{0001}"), "ctrl\\u0001");
        assert_eq!(json_escape("https://a.it/?q=1&x=2"), "https://a.it/?q=1&x=2");
    }

    #[test]
    fn writes_a_line_per_event() {
        let dir = std::env::temp_dir().join(format!("kiosk-log-test-{}", std::process::id()));
        let path = dir.join("events.jsonl");
        let log = EventLog::open(&path).expect("apertura del log");
        log.log(
            "test_event",
            &[
                ("text", Value::Str("a\"b")),
                ("count", Value::Int(3)),
                ("ok", Value::Bool(true)),
            ],
        );
        let content = std::fs::read_to_string(&path).expect("lettura del log");
        let line = content.lines().next().expect("una riga");
        assert!(line.starts_with('{') && line.ends_with('}'));
        assert!(line.contains("\"event\":\"test_event\""));
        assert!(line.contains("\"text\":\"a\\\"b\""));
        assert!(line.contains("\"count\":3"));
        assert!(line.contains("\"ok\":true"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
