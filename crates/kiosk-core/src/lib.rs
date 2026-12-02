//! Libreria di base per una sessione kiosk Linux.
//!
//! Il progetto è indipendente e non è affiliato a Safe Exam Browser (SEB).
//! Non implementa né riproduce le chiavi, i protocolli o i formati di SEB:
//! è un chiosco generico che applica restrizioni su processi, rete e sessione.
//!
//! Moduli:
//! - [`crypto`]: SHA-256, HMAC, PBKDF2 e hash della password di uscita
//! - [`config`]: formato di configurazione e validazione
//! - [`policy`]: politica sugli URL (consenti/divieto con caratteri jolly)
//! - [`proxy`]: proxy HTTP/CONNECT locale che applica la politica
//! - [`eventlog`]: log strutturato in JSON Lines
//! - [`process`]: scansione e terminazione dei processi dell'utente
//! - [`lockdown`]: controlli di sicurezza del sistema
//! - [`integrity`]: hash dell'eseguibile
//! - [`ipc`]: socket di amministrazione per l'uscita con password

pub mod config;
pub mod crypto;
pub mod eventlog;
pub mod integrity;
pub mod ipc;
pub mod lockdown;
pub mod policy;
pub mod process;
pub mod proxy;
