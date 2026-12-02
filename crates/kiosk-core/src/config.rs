//! Formato di configurazione della sessione kiosk.
//!
//! Il file è una sequenza di righe `chiave = valore`. I commenti iniziano con
//! `#` (fuori dalle virgolette). I valori possono essere racchiusi tra
//! virgolette doppie, con `\"` e `\\` come sequenze di escape. Le chiavi
//! sconosciute o ripetute sono errori, per intercettare i refusi.
//!
//! Le chiavi `allowed_url` e `blocked_url` possono comparire più volte.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;

use crate::crypto::PasswordHash;

/// Chiavi che possono essere ripetute.
pub const LIST_KEYS: &[&str] = &["allowed_url", "blocked_url"];

/// Tutte le chiavi accettate.
pub const KNOWN_KEYS: &[&str] = &[
    "session.name",
    "start_url",
    "allowed_url",
    "blocked_url",
    "quit_password_hash",
    "browser.command",
    "browser.args",
    "compositor.command",
    "compositor.args",
    "lockdown.kill_other_processes",
    "lockdown.require_checks",
    "restart.max_attempts",
    "restart.delay_seconds",
    "admin.socket",
    "log.path",
    "integrity.expected_sha256",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Io(String),
    Syntax { line: usize, message: String },
    UnknownKey(String),
    DuplicateKey(String),
    MissingKey(String),
    InvalidValue { key: String, message: String },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Io(e) => write!(f, "errore di I/O: {}", e),
            ConfigError::Syntax { line, message } => write!(f, "riga {}: {}", line, message),
            ConfigError::UnknownKey(k) => write!(f, "chiave sconosciuta: {}", k),
            ConfigError::DuplicateKey(k) => write!(f, "chiave ripetuta: {}", k),
            ConfigError::MissingKey(k) => write!(f, "chiave obbligatoria mancante: {}", k),
            ConfigError::InvalidValue { key, message } => {
                write!(f, "valore non valido per '{}': {}", key, message)
            }
        }
    }
}

impl std::error::Error for ConfigError {}

fn invalid(key: &str, message: &str) -> ConfigError {
    ConfigError::InvalidValue {
        key: key.to_string(),
        message: message.to_string(),
    }
}

/// Rimuove il commento da una riga, rispettando le virgolette.
fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..i],
            _ => {}
        }
    }
    line
}

/// Toglie le virgolette e risolve le sequenze di escape.
fn unquote(value: &str, line: usize) -> Result<String, ConfigError> {
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        let inner = &value[1..value.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some(other) => {
                        return Err(ConfigError::Syntax {
                            line,
                            message: format!("sequenza di escape non valida: \\{}", other),
                        })
                    }
                    None => {
                        return Err(ConfigError::Syntax {
                            line,
                            message: "sequenza di escape incompleta".to_string(),
                        })
                    }
                }
            } else {
                out.push(c);
            }
        }
        Ok(out)
    } else {
        Ok(value.to_string())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    values: BTreeMap<String, Vec<String>>,
}

impl Config {
    /// Analizza il testo di configurazione.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (idx, raw) in text.lines().enumerate() {
            let line_no = idx + 1;
            let line = strip_comment(raw).trim().to_string();
            if line.is_empty() {
                continue;
            }
            let (key, value) = match line.split_once('=') {
                Some(kv) => kv,
                None => {
                    return Err(ConfigError::Syntax {
                        line: line_no,
                        message: "manca '=' (atteso: chiave = valore)".to_string(),
                    })
                }
            };
            let key = key.trim().to_string();
            if key.is_empty() {
                return Err(ConfigError::Syntax {
                    line: line_no,
                    message: "chiave vuota".to_string(),
                });
            }
            if !KNOWN_KEYS.contains(&key.as_str()) {
                return Err(ConfigError::UnknownKey(key));
            }
            let value = unquote(value.trim(), line_no)?;
            let is_list = LIST_KEYS.contains(&key.as_str());
            let entry = values.entry(key.clone()).or_default();
            if !is_list && !entry.is_empty() {
                return Err(ConfigError::DuplicateKey(key));
            }
            entry.push(value);
        }
        Ok(Config { values })
    }

    /// Carica la configurazione da un file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path)
            .map_err(|e| ConfigError::Io(format!("{}: {}", path.display(), e)))?;
        Self::parse(&text)
    }

    /// Primo valore di una chiave.
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.values
            .get(key)
            .and_then(|v| v.first())
            .map(|s| s.as_str())
    }

    /// Tutti i valori di una chiave (vuoto se assente).
    pub fn get_all(&self, key: &str) -> &[String] {
        match self.values.get(key) {
            Some(v) => v.as_slice(),
            None => &[],
        }
    }

    /// Valore obbligatorio e non vuoto.
    pub fn require_str(&self, key: &str) -> Result<&str, ConfigError> {
        match self.get_str(key) {
            Some(v) if !v.is_empty() => Ok(v),
            _ => Err(ConfigError::MissingKey(key.to_string())),
        }
    }

    /// Valore booleano facoltativo (`true`/`false`, `yes`/`no`, `1`/`0`).
    pub fn get_bool(&self, key: &str) -> Result<Option<bool>, ConfigError> {
        match self.get_str(key) {
            None => Ok(None),
            Some(v) => match v.to_ascii_lowercase().as_str() {
                "true" | "yes" | "1" => Ok(Some(true)),
                "false" | "no" | "0" => Ok(Some(false)),
                _ => Err(invalid(
                    key,
                    &format!("atteso true/false, trovato '{}'", v),
                )),
            },
        }
    }

    /// Valore intero facoltativo.
    pub fn get_u32(&self, key: &str) -> Result<Option<u32>, ConfigError> {
        match self.get_str(key) {
            None => Ok(None),
            Some(v) => v.parse::<u32>().map(Some).map_err(|_| {
                invalid(
                    key,
                    &format!("atteso un intero non negativo, trovato '{}'", v),
                )
            }),
        }
    }

    /// Verifica che la configurazione sia completa e coerente.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let start = self.require_str("start_url")?;
        if !start.starts_with("https://") {
            return Err(invalid("start_url", "deve iniziare con https://"));
        }
        if start.chars().any(char::is_whitespace) {
            return Err(invalid("start_url", "non può contenere spazi"));
        }

        let allowed = self.get_all("allowed_url");
        if allowed.is_empty() {
            return Err(ConfigError::MissingKey("allowed_url".to_string()));
        }
        for pattern in allowed {
            if pattern.trim().is_empty() {
                return Err(invalid("allowed_url", "regola vuota"));
            }
        }
        for pattern in self.get_all("blocked_url") {
            if pattern.trim().is_empty() {
                return Err(invalid("blocked_url", "regola vuota"));
            }
        }

        let hash = self.require_str("quit_password_hash")?;
        PasswordHash::parse(hash).map_err(|e| invalid("quit_password_hash", &e.to_string()))?;

        self.require_str("browser.command")?;

        if let Some(n) = self.get_u32("restart.max_attempts")? {
            if n > 1000 {
                return Err(invalid("restart.max_attempts", "massimo 1000"));
            }
        }
        if let Some(n) = self.get_u32("restart.delay_seconds")? {
            if n > 3600 {
                return Err(invalid("restart.delay_seconds", "massimo 3600"));
            }
        }
        for key in ["admin.socket", "log.path"] {
            if let Some(value) = self.get_str(key) {
                if !value.starts_with('/') {
                    return Err(invalid(key, "deve essere un percorso assoluto"));
                }
            }
        }
        if let Some(value) = self.get_str("integrity.expected_sha256") {
            if value.len() != 64 || crate::crypto::unhex(value).is_none() {
                return Err(invalid(
                    "integrity.expected_sha256",
                    "attesi 64 caratteri esadecimali",
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Hash di "password-di-prova" (PBKDF2-HMAC-SHA256, 10000 iterazioni),
    // generato con hashlib di Python.
    const VALID_HASH: &str = "pbkdf2-sha256$10000$30313233343536373839616263646566$0544c93d42d14b7fb3685ec8a742ec6ed663680453146202e14274e363569e16";

    fn sample() -> String {
        format!(
            "# commento\n\
             session.name = \"esame\"\n\
             start_url = \"https://esempio.it/esame\"   # URL iniziale\n\
             allowed_url = \"https://esempio.it/*\"\n\
             allowed_url = https://cdn.esempio.it/*\n\
             blocked_url = \"*\"\n\
             quit_password_hash = \"{}\"\n\
             browser.command = \"/usr/bin/chromium\"\n\
             restart.max_attempts = 3\n\
             lockdown.require_checks = yes\n",
            VALID_HASH
        )
    }

    #[test]
    fn parses_values_and_comments() {
        let cfg = Config::parse(&sample()).expect("configurazione valida");
        assert_eq!(cfg.get_str("session.name"), Some("esame"));
        assert_eq!(cfg.get_str("start_url"), Some("https://esempio.it/esame"));
        assert_eq!(cfg.get_all("allowed_url").len(), 2);
        assert_eq!(cfg.get_all("allowed_url")[1], "https://cdn.esempio.it/*");
        assert_eq!(cfg.get_u32("restart.max_attempts").unwrap(), Some(3));
        assert_eq!(cfg.get_bool("lockdown.require_checks").unwrap(), Some(true));
        assert_eq!(cfg.get_bool("lockdown.kill_other_processes").unwrap(), None);
        assert_eq!(cfg.get_all("inesistente").len(), 0);
    }

    #[test]
    fn validation_accepts_a_complete_config() {
        let cfg = Config::parse(&sample()).unwrap();
        assert_eq!(cfg.validate(), Ok(()));
    }

    #[test]
    fn validation_rejects_malformed_password_hash() {
        let text = sample().replace(VALID_HASH, "non-è-un-hash");
        let cfg = Config::parse(&text).unwrap();
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InvalidValue { .. })
        ));
    }

    #[test]
    fn rejects_unknown_and_duplicate_keys() {
        assert_eq!(
            Config::parse("ciao = 1"),
            Err(ConfigError::UnknownKey("ciao".to_string()))
        );
        assert_eq!(
            Config::parse("start_url = https://a.it\nstart_url = https://b.it"),
            Err(ConfigError::DuplicateKey("start_url".to_string()))
        );
    }

    #[test]
    fn rejects_malformed_lines() {
        assert!(matches!(
            Config::parse("start_url https://a.it"),
            Err(ConfigError::Syntax { line: 1, .. })
        ));
        assert!(matches!(
            Config::parse("\n\n= valore"),
            Err(ConfigError::Syntax { line: 3, .. })
        ));
    }

    #[test]
    fn validation_requires_https_start_url() {
        let text = sample().replace("https://esempio.it/esame", "http://esempio.it/esame");
        let cfg = Config::parse(&text).unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validation_requires_allowed_url() {
        let text = sample()
            .lines()
            .filter(|l| !l.starts_with("allowed_url"))
            .collect::<Vec<_>>()
            .join("\n");
        let cfg = Config::parse(&text).unwrap();
        assert_eq!(
            cfg.validate(),
            Err(ConfigError::MissingKey("allowed_url".to_string()))
        );
    }

    #[test]
    fn rejects_invalid_typed_values() {
        let cfg = Config::parse("restart.max_attempts = tanti").unwrap();
        assert!(matches!(
            cfg.get_u32("restart.max_attempts"),
            Err(ConfigError::InvalidValue { .. })
        ));
        let cfg = Config::parse("lockdown.require_checks = forse").unwrap();
        assert!(cfg.get_bool("lockdown.require_checks").is_err());
    }

    #[test]
    fn quotes_and_escapes() {
        let cfg = Config::parse("session.name = \"a \\\"b\\\" c\"").unwrap();
        assert_eq!(cfg.get_str("session.name"), Some("a \"b\" c"));
        // un '#' dentro le virgolette non è un commento
        let cfg = Config::parse("session.name = \"a#b\"").unwrap();
        assert_eq!(cfg.get_str("session.name"), Some("a#b"));
    }
}
