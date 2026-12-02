//! Controllo di integrità dell'eseguibile.
//!
//! È un controllo di coerenza, non una firma: chi può scrivere il binario
//! può anche cambiare la configurazione. Non ha la pretesa di resistere a
//! un amministratore locale.

use std::path::Path;

use crate::crypto::{hex, sha256};

/// SHA-256 (esadecimale) di un file.
pub fn sha256_of_file(path: &Path) -> std::io::Result<String> {
    let data = std::fs::read(path)?;
    Ok(hex(&sha256(&data)))
}

/// SHA-256 (esadecimale) dell'eseguibile in esecuzione.
pub fn current_executable_sha256() -> std::io::Result<String> {
    sha256_of_file(&std::env::current_exe()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_a_file() {
        let path = std::env::temp_dir().join(format!("kiosk-integrity-{}", std::process::id()));
        std::fs::write(&path, b"abc").unwrap();
        assert_eq!(
            sha256_of_file(&path).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let _ = std::fs::remove_file(&path);
    }
}
