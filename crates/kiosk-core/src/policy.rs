//! Politica sugli URL: regole di consenso e di divieto con caratteri jolly.
//!
//! Le regole sono confrontate con l'URL normalizzato (schema e host in
//! minuscolo, credenziali rimosse). Nei modelli `*` corrisponde a una
//! sequenza qualsiasi di caratteri (anche vuota) e `?` a un solo carattere.
//!
//! L'ordine di valutazione è:
//! 1. se una regola di divieto corrisponde, l'URL è bloccato;
//! 2. se una regola di consenso corrisponde, l'URL è consentito;
//! 3. altrimenti l'URL è bloccato (predefinito: divieto).
//!
//! Attenzione: un modello come `https://esempio.it*` corrisponde anche a
//! `https://esempio.it.malevolo.com/`. Usare sempre `https://esempio.it/*`.

/// Esito della valutazione di un URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow { rule: String },
    Block { reason: String },
}

impl Decision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Decision::Allow { .. })
    }

    /// Regola che ha consentito l'URL, oppure motivo del blocco.
    pub fn reason(&self) -> &str {
        match self {
            Decision::Allow { rule } => rule,
            Decision::Block { reason } => reason,
        }
    }
}

/// Normalizza un URL: schema e host in minuscolo, credenziali rimosse.
pub fn normalize_url(url: &str) -> String {
    let url = url.trim();
    let (scheme, rest) = match url.split_once("://") {
        Some(parts) => parts,
        None => return url.to_string(),
    };
    let mut end = rest.len();
    for c in ['/', '?', '#'] {
        if let Some(i) = rest.find(c) {
            if i < end {
                end = i;
            }
        }
    }
    let (authority, tail) = rest.split_at(end);
    let host = match authority.rfind('@') {
        Some(i) => &authority[i + 1..],
        None => authority,
    };
    format!(
        "{}://{}{}",
        scheme.to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        tail
    )
}

/// Forma normalizzata e, per gli URL composti solo da schema e autorità,
/// la forma equivalente con o senza slash finale.
fn canonical_forms(url: &str) -> (String, Option<String>) {
    let primary = normalize_url(url);
    let alternate = match primary.split_once("://") {
        Some((_, rest))
            if rest.ends_with('/')
                && rest.len() > 1
                && !rest[..rest.len() - 1].contains('/')
                && !rest.contains('?')
                && !rest.contains('#') =>
        {
            Some(primary[..primary.len() - 1].to_string())
        }
        Some((_, rest))
            if !rest.is_empty()
                && !rest.contains('/')
                && !rest.contains('?')
                && !rest.contains('#') =>
        {
            Some(format!("{}/", primary))
        }
        _ => None,
    };
    (primary, alternate)
}

/// Corrispondenza con caratteri jolly (`*` e `?`).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star: Option<usize> = None;
    let mut mark = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[derive(Debug, Clone)]
pub struct UrlPolicy {
    allow: Vec<String>,
    block: Vec<String>,
}

impl UrlPolicy {
    pub fn new(allow: Vec<String>, block: Vec<String>) -> Self {
        UrlPolicy {
            allow: allow
                .iter()
                .map(|p| normalize_url(p))
                .filter(|p| !p.is_empty())
                .collect(),
            block: block
                .iter()
                .map(|p| normalize_url(p))
                .filter(|p| !p.is_empty())
                .collect(),
        }
    }

    fn matches(rule: &str, primary: &str, alternate: &Option<String>) -> bool {
        if glob_match(rule, primary) {
            return true;
        }
        match alternate {
            Some(alt) => glob_match(rule, alt),
            None => false,
        }
    }

    /// Valuta un URL rispetto alla politica.
    pub fn decide(&self, url: &str) -> Decision {
        let (primary, alternate) = canonical_forms(url);
        for rule in &self.block {
            if Self::matches(rule, &primary, &alternate) {
                return Decision::Block {
                    reason: format!("regola di divieto: {}", rule),
                };
            }
        }
        for rule in &self.allow {
            if Self::matches(rule, &primary, &alternate) {
                return Decision::Allow { rule: rule.clone() };
            }
        }
        Decision::Block {
            reason: "nessuna regola di consenso corrispondente (predefinito: divieto)".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_basics() {
        assert!(glob_match("*", "qualsiasi"));
        assert!(glob_match("https://a.it/*", "https://a.it/"));
        assert!(glob_match("https://a.it/*", "https://a.it/x/y"));
        assert!(!glob_match("https://a.it/*", "https://a.it"));
        assert!(glob_match("https://*.a.it/*", "https://b.a.it/x"));
        assert!(!glob_match("https://*.a.it/*", "https://a.it/x"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
        assert!(glob_match("**", "abc"));
        assert!(glob_match("*a*b*c*", "xxaxxbxxcxx"));
        assert!(!glob_match("", "abc"));
        assert!(glob_match("", ""));
    }

    #[test]
    fn normalization() {
        assert_eq!(
            normalize_url("HTTPS://Example.COM/Path?Q=1"),
            "https://example.com/Path?Q=1"
        );
        assert_eq!(
            normalize_url("https://user:pass@Example.com/x"),
            "https://example.com/x"
        );
        assert_eq!(normalize_url("  https://example.com  "), "https://example.com");
        assert_eq!(normalize_url("mailto:a@b.it"), "mailto:a@b.it");
    }

    #[test]
    fn default_is_deny_and_block_wins() {
        let p = UrlPolicy::new(
            vec!["https://a.it/*".to_string()],
            vec!["https://a.it/segreto*".to_string()],
        );
        assert!(p.decide("https://a.it/pagina").is_allowed());
        assert!(!p.decide("https://a.it/segreto/1").is_allowed());
        assert!(!p.decide("https://b.it/").is_allowed());
        assert!(!p.decide("file:///etc/passwd").is_allowed());
        assert!(p.decide("HTTPS://A.IT/pagina").is_allowed());
    }

    #[test]
    fn authority_only_forms_are_equivalent() {
        let p = UrlPolicy::new(vec!["https://a.it".to_string()], vec![]);
        assert!(p.decide("https://a.it/").is_allowed());
        let q = UrlPolicy::new(vec!["https://a.it/".to_string()], vec![]);
        assert!(q.decide("https://a.it").is_allowed());
        // una porta diversa non corrisponde
        assert!(!p.decide("https://a.it:8443/").is_allowed());
        // un percorso diverso non corrisponde
        assert!(!p.decide("https://a.it/altro").is_allowed());
    }

    #[test]
    fn wildcard_must_not_leak_to_other_hosts() {
        let p = UrlPolicy::new(vec!["https://a.it:*/*".to_string()], vec![]);
        assert!(p.decide("https://a.it:8443/x").is_allowed());
        assert!(!p.decide("https://a.it.malevolo.com/").is_allowed());
        assert!(!p.decide("https://a.itsomething.it/").is_allowed());
    }

    #[test]
    fn decision_reason() {
        let p = UrlPolicy::new(vec!["https://a.it/*".to_string()], vec![]);
        let allowed = p.decide("https://a.it/x");
        assert_eq!(allowed.reason(), "https://a.it/*");
        let blocked = p.decide("https://b.it/x");
        assert!(!blocked.is_allowed());
        assert!(!blocked.reason().is_empty());
    }
}
