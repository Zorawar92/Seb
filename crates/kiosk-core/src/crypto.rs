//! Primitive crittografiche essenziali, senza dipendenze esterne.
//!
//! * SHA-256 (FIPS 180-4)
//! * HMAC-SHA256 (RFC 2104)
//! * PBKDF2-HMAC-SHA256 (RFC 8018)
//!
//! Servono per l'hash della password di uscita e per il controllo di
//! integrità dell'eseguibile. Non sostituiscono una libreria crittografica
//! certificata: in questo progetto l'hash è leggibile solo da root e la
//! password protegge un'azione locale.

use std::fmt;
use std::fs::File;
use std::io::Read;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Stato di un calcolo SHA-256 incrementale.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Sha256 {
            state: H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        let mut rest = data;

        if self.buf_len > 0 {
            let take = std::cmp::min(64 - self.buf_len, rest.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&rest[..take]);
            self.buf_len += take;
            rest = &rest[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }

        while rest.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&rest[..64]);
            compress(&mut self.state, &block);
            rest = &rest[64..];
        }

        if !rest.is_empty() {
            self.buf[..rest.len()].copy_from_slice(rest);
            self.buf_len = rest.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        let pad_len = if self.buf_len < 56 {
            56 - self.buf_len
        } else {
            120 - self.buf_len
        };
        let mut tail = [0u8; 72];
        tail[0] = 0x80;
        tail[pad_len..pad_len + 8].copy_from_slice(&bit_len.to_be_bytes());
        self.update(&tail[..pad_len + 8]);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// SHA-256 di un blocco di dati.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Rappresentazione esadecimale minuscola.
pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodifica una stringa esadecimale; `None` se non è valida.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Some(out)
}

/// HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner);
    outer.finalize()
}

/// PBKDF2 con HMAC-SHA256 (RFC 8018).
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut block_index: u32 = 1;
    while out.len() < out_len {
        let mut msg = Vec::with_capacity(salt.len() + 4);
        msg.extend_from_slice(salt);
        msg.extend_from_slice(&block_index.to_be_bytes());

        let mut u = hmac_sha256(password, &msg);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha256(password, &u);
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }

        let take = std::cmp::min(32, out_len - out.len());
        out.extend_from_slice(&t[..take]);
        block_index = block_index.wrapping_add(1);
    }
    out
}

/// Confronto a tempo costante.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Byte casuali letti da `/dev/urandom`.
pub fn random_bytes(n: usize) -> Result<Vec<u8>, CryptoError> {
    let mut file = File::open("/dev/urandom").map_err(|e| CryptoError::Io(e.to_string()))?;
    let mut out = vec![0u8; n];
    file.read_exact(&mut out)
        .map_err(|e| CryptoError::Io(e.to_string()))?;
    Ok(out)
}

/// Numero di iterazioni predefinito per PBKDF2.
pub const DEFAULT_ITERATIONS: u32 = 600_000;

/// Numero minimo di iterazioni accettato in un hash memorizzato.
pub const MIN_ITERATIONS: u32 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    Io(String),
    InvalidHash(String),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::Io(e) => write!(f, "errore di I/O: {}", e),
            CryptoError::InvalidHash(m) => write!(f, "hash non valido: {}", m),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Hash di una password, serializzato come
/// `pbkdf2-sha256$<iterazioni>$<salt_hex>$<hash_hex>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordHash {
    pub iterations: u32,
    pub salt: Vec<u8>,
    pub hash: Vec<u8>,
}

impl fmt::Display for PasswordHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "pbkdf2-sha256${}${}${}",
            self.iterations,
            hex(&self.salt),
            hex(&self.hash)
        )
    }
}

impl PasswordHash {
    /// Crea un nuovo hash con salt casuale.
    pub fn new(password: &str, iterations: u32) -> Result<Self, CryptoError> {
        if iterations < MIN_ITERATIONS {
            return Err(CryptoError::InvalidHash(format!(
                "iterazioni insufficienti (minimo {})",
                MIN_ITERATIONS
            )));
        }
        let salt = random_bytes(16)?;
        let hash = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iterations, 32);
        Ok(PasswordHash {
            iterations,
            salt,
            hash,
        })
    }

    /// Analizza un hash serializzato.
    pub fn parse(encoded: &str) -> Result<Self, CryptoError> {
        let parts: Vec<&str> = encoded.trim().split('$').collect();
        if parts.len() != 4 || parts[0] != "pbkdf2-sha256" {
            return Err(CryptoError::InvalidHash(
                "formato atteso: pbkdf2-sha256$<iterazioni>$<salt_hex>$<hash_hex>".to_string(),
            ));
        }
        let iterations: u32 = parts[1]
            .parse()
            .map_err(|_| CryptoError::InvalidHash("numero di iterazioni non valido".to_string()))?;
        if iterations < MIN_ITERATIONS {
            return Err(CryptoError::InvalidHash(format!(
                "iterazioni insufficienti (minimo {})",
                MIN_ITERATIONS
            )));
        }
        let salt = unhex(parts[2])
            .ok_or_else(|| CryptoError::InvalidHash("salt non valido".to_string()))?;
        let hash = unhex(parts[3])
            .ok_or_else(|| CryptoError::InvalidHash("hash non valido".to_string()))?;
        if salt.len() < 16 {
            return Err(CryptoError::InvalidHash(
                "salt troppo corto (minimo 16 byte)".to_string(),
            ));
        }
        if hash.len() != 32 {
            return Err(CryptoError::InvalidHash(
                "hash di lunghezza inattesa (attesi 32 byte)".to_string(),
            ));
        }
        Ok(PasswordHash {
            iterations,
            salt,
            hash,
        })
    }

    /// Verifica una password rispetto all'hash.
    pub fn verify(&self, password: &str) -> bool {
        let candidate =
            pbkdf2_hmac_sha256(password.as_bytes(), &self.salt, self.iterations, self.hash.len());
        ct_eq(&candidate, &self.hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_answers() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn sha256_streaming_matches_one_shot() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let one_shot = sha256(&data);
        let mut h = Sha256::new();
        for chunk in data.chunks(7) {
            h.update(chunk);
        }
        assert_eq!(one_shot, h.finalize());
    }

    #[test]
    fn hmac_rfc4231_case_2() {
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn pbkdf2_known_answers() {
        assert_eq!(
            hex(&pbkdf2_hmac_sha256(b"password", b"salt", 1, 32)),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        assert_eq!(
            hex(&pbkdf2_hmac_sha256(b"password", b"salt", 2, 32)),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }

    #[test]
    fn hex_round_trip() {
        let data = [0u8, 1, 15, 16, 127, 128, 255];
        assert_eq!(hex(&data), "00010f107f80ff");
        assert_eq!(unhex("00010F107f80ff").unwrap(), data);
        assert!(unhex("abc").is_none());
        assert!(unhex("zz").is_none());
    }

    #[test]
    fn password_hash_round_trip() {
        let salt = b"0123456789abcdef".to_vec();
        let hash = pbkdf2_hmac_sha256(b"pw", &salt, MIN_ITERATIONS, 32);
        let original = PasswordHash {
            iterations: MIN_ITERATIONS,
            salt,
            hash,
        };
        let encoded = original.to_string();
        let parsed = PasswordHash::parse(&encoded).expect("formato valido");
        assert_eq!(parsed, original);
        assert!(parsed.verify("pw"));
        assert!(!parsed.verify("pw "));
        assert!(!parsed.verify("altro"));
    }

    #[test]
    fn verifies_hash_generated_by_python_hashlib() {
        // Generato con:
        // hashlib.pbkdf2_hmac('sha256', b'password-di-prova', salt, 10000, 32)
        let encoded = "pbkdf2-sha256$10000$30313233343536373839616263646566$0544c93d42d14b7fb3685ec8a742ec6ed663680453146202e14274e363569e16";
        let parsed = PasswordHash::parse(encoded).unwrap();
        assert!(parsed.verify("password-di-prova"));
        assert!(!parsed.verify("Password-di-prova"));
    }

    #[test]
    fn rejects_malformed_hashes() {
        assert!(PasswordHash::parse("non-è-un-hash").is_err());
        assert!(PasswordHash::parse("pbkdf2-sha256$1$00$00").is_err());
        assert!(PasswordHash::parse("pbkdf2-sha256$600000$00$00").is_err());
    }

    #[test]
    fn constant_time_eq() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}
