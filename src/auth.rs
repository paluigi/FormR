//! Admin authentication: password verification and signed session cookies.
//!
//! Sessions are stateless. A token is `expiry.nonce.tag`, where `tag` is an
//! HMAC of the first two parts under `SESSION_SECRET`, so no server-side
//! session table is needed and tokens cannot be forged without the secret.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use axum::http::{HeaderMap, header};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::Password;
use crate::util::hex;

/// Name of the session cookie.
pub const SESSION_COOKIE: &str = "formr_session";

/// How long a login stays valid.
const SESSION_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Separates the parts of a session token.
const SEPARATOR: char = '.';

/// Domain separator so session tags cannot be confused with other HMAC uses.
const TAG_CONTEXT: &[u8] = b"formr-session";

/// Verifies credentials and mints or validates session tokens.
pub struct SessionManager {
    secret: Vec<u8>,
    username: String,
    password: Password,
}

impl SessionManager {
    pub fn new(username: String, password: Password, secret: Vec<u8>) -> Self {
        Self {
            secret,
            username,
            password,
        }
    }

    /// Constant-time check of the admin credentials. Both factors are always
    /// evaluated, so a wrong username costs the same as a wrong password.
    pub fn verify_login(&self, username: &str, password: &str) -> bool {
        let username_ok = constant_time_eq(username.as_bytes(), self.username.as_bytes());
        let password_ok = self.verify_password(password);
        username_ok & password_ok
    }

    /// Mints a session token valid for [`SESSION_TTL`].
    pub fn issue(&self) -> String {
        self.mint(unix_now() + SESSION_TTL.as_secs())
    }

    /// Whether `token` is a genuine session that has not expired.
    pub fn verify(&self, token: &str) -> bool {
        let mut parts = token.split(SEPARATOR);
        let (Some(expires), Some(nonce), Some(tag), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        let Ok(expires) = expires.parse::<u64>() else {
            return false;
        };
        if unix_now() >= expires {
            return false;
        }
        constant_time_eq(self.tag(expires, nonce).as_bytes(), tag.as_bytes())
    }

    /// `Set-Cookie` value that establishes a session.
    pub fn login_cookie(&self, token: &str, secure: bool) -> String {
        cookie(Some(token), SESSION_TTL.as_secs(), secure)
    }

    /// Builds a token that is valid until `expires` (unix seconds).
    fn mint(&self, expires: u64) -> String {
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        format!(
            "{expires}{SEPARATOR}{nonce}{SEPARATOR}{}",
            self.tag(expires, &nonce)
        )
    }

    fn verify_password(&self, supplied: &str) -> bool {
        match &self.password {
            Password::Plain(expected) => constant_time_eq(supplied.as_bytes(), expected.as_bytes()),
            Password::Argon2Hash(hash) => Argon2::default()
                .verify_password(supplied.as_bytes(), hash.as_str())
                .is_ok(),
        }
    }

    fn tag(&self, expires: u64, nonce: &str) -> String {
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&self.secret) else {
            // HMAC accepts keys of any length, so this cannot happen; fail closed.
            return String::new();
        };
        mac.update(TAG_CONTEXT);
        mac.update(&expires.to_be_bytes());
        mac.update(nonce.as_bytes());
        hex(&mac.finalize().into_bytes())
    }
}

/// `Set-Cookie` value that clears the session.
pub fn logout_cookie(secure: bool) -> String {
    cookie(None, 0, secure)
}

/// Extracts the session token from a request's `Cookie` header, if present.
pub fn session_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|header| header.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == SESSION_COOKIE)
        .map(|(_, value)| value.trim().to_owned())
}

/// Produces a PHC-format Argon2id hash of `password` for `ADMIN_PASSWORD`.
pub fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    Ok(Argon2::default()
        .hash_password(password.as_bytes())?
        .to_string())
}

/// Builds a session cookie with the attributes the admin area relies on.
fn cookie(value: Option<&str>, max_age: u64, secure: bool) -> String {
    let mut cookie = format!(
        "{SESSION_COOKIE}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}",
        value.unwrap_or_default()
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// Compares two secrets without leaking where they differ. Lengths are hidden
/// by comparing digests rather than the bytes themselves.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    Sha256::digest(a)
        .as_slice()
        .ct_eq(Sha256::digest(b).as_slice())
        .into()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager() -> SessionManager {
        SessionManager::new(
            "luigi".into(),
            Password::Plain("hunter2".into()),
            b"0123456789abcdef0123456789abcdef".to_vec(),
        )
    }

    #[test]
    fn issued_tokens_verify() {
        let sessions = manager();
        let token = sessions.issue();
        assert!(sessions.verify(&token));
        assert_eq!(token.split(SEPARATOR).count(), 3);
    }

    #[test]
    fn session_cookie_carries_the_required_attributes() {
        let sessions = manager();
        let token = sessions.issue();

        let cookie = sessions.login_cookie(&token, true);
        assert!(cookie.starts_with(&format!("{SESSION_COOKIE}={token}")));
        for attribute in ["Path=/", "HttpOnly", "SameSite=Lax", "Max-Age=", "Secure"] {
            assert!(
                cookie.contains(attribute),
                "missing {attribute} in {cookie}"
            );
        }
        let cookie = sessions.login_cookie(&token, false);
        assert!(
            !cookie.contains("Secure"),
            "plain http deployments must omit Secure"
        );

        let logout = logout_cookie(false);
        assert!(logout.starts_with(&format!("{SESSION_COOKIE}=;")));
        assert!(logout.contains("Max-Age=0"));
    }

    #[test]
    fn tampered_truncated_or_forged_tokens_are_rejected() {
        let sessions = manager();
        let token = sessions.issue();

        let mut flipped = token.clone();
        flipped.pop();
        flipped.push(if token.ends_with('0') { '1' } else { '0' });
        assert!(!sessions.verify(&flipped), "modified tag");

        assert!(!sessions.verify(&token[..token.len() / 2]), "truncated");
        assert!(!sessions.verify("9999999999.nonce.deadbeef"), "forged");
        assert!(!sessions.verify(""), "empty");
    }

    #[test]
    fn tokens_are_bound_to_the_secret() {
        let token = manager().issue();
        let other = SessionManager::new(
            "luigi".into(),
            Password::Plain("hunter2".into()),
            b"another-secret-another-secret-00".to_vec(),
        );
        assert!(!other.verify(&token));
    }

    #[test]
    fn expired_tokens_stop_working() {
        let sessions = manager();
        assert!(
            !sessions.verify(&sessions.mint(unix_now() - 1)),
            "already expired"
        );
        assert!(
            sessions.verify(&sessions.mint(unix_now() + 60)),
            "still valid"
        );
    }

    #[test]
    fn login_checks_both_factors() {
        let sessions = manager();
        assert!(sessions.verify_login("luigi", "hunter2"));
        assert!(!sessions.verify_login("luigi", "wrong"));
        assert!(!sessions.verify_login("LUIGI", "hunter2"));
        assert!(!sessions.verify_login("", ""));
    }

    #[test]
    fn argon2_hashes_are_recognised_and_verified() {
        let hash = hash_password("correct horse").expect("hashing works");
        assert!(hash.starts_with("$argon2id$"));
        assert!(matches!(Password::parse(&hash), Password::Argon2Hash(_)));

        let sessions = SessionManager::new("luigi".into(), Password::parse(&hash), Vec::new());
        assert!(sessions.verify_login("luigi", "correct horse"));
        assert!(!sessions.verify_login("luigi", "wrong horse"));
    }

    #[test]
    fn session_token_is_found_among_other_cookies() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            "theme=dark; formr_session=abc.123.def ; other=1"
                .parse()
                .expect("valid header value"),
        );
        assert_eq!(session_token(&headers).as_deref(), Some("abc.123.def"));
        assert!(session_token(&HeaderMap::new()).is_none());
    }
}
