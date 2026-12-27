//! Admin authentication: password verification, session cookies and API keys.
//!
//! A session is a row in the database and a random token in the cookie. The
//! database keeps only a hash of the token, so a copy of the database cannot
//! be pasted into a browser, and every session can be ended on its own. An
//! API key works the same way, for programs instead of browsers.

use std::sync::Arc;
use std::time::Duration;

use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use axum::http::{HeaderMap, header};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::Password;
use crate::util::hex;

/// Name of the session cookie over plain http.
pub const SESSION_COOKIE: &str = "formr_session";

/// The same over https, under a prefix that demands `Secure` and forbids a
/// `Domain`: no other host, a sibling sub-domain included, may set or replace
/// it, and the browser drops it if it ever comes without TLS.
pub const SECURE_SESSION_COOKIE: &str = "__Host-formr_session";

/// How every API key starts, so that one is recognised wherever it turns up.
pub const API_KEY_PREFIX: &str = "formr_";

/// Random bytes in an API key after the prefix: 160 bits.
pub const API_KEY_BYTES: usize = 20;

/// Characters of an API key kept beside its hash, to tell the keys apart in
/// the list. Too short to sign in with.
pub const API_KEY_SHOWN: usize = 12;

/// Longest token accepted from an `Authorization` header, so that nothing
/// hands the hash a whole request's worth of text.
const MAX_BEARER_CHARS: usize = 200;

/// How long a login stays valid, however often it is used.
pub const SESSION_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// A login that is not used for this long ends before that.
pub const IDLE_TTL: Duration = Duration::from_secs(14 * 24 * 60 * 60);

/// How seldom a session's last use is written down, so that a busy admin
/// does not turn every request into a write.
pub const TOUCH_EVERY: Duration = Duration::from_secs(60 * 60);

/// How long a login that still waits for its second factor may try, counted
/// from the moment its password was accepted. Ten minutes at five attempts a
/// minute is as far as a stolen password gets without the authenticator.
pub const CODE_TTL: Duration = Duration::from_secs(10 * 60);

/// Domain separator of the CSRF tokens derived from a session.
const CSRF_CONTEXT: &[u8] = b"formr-csrf";

/// Verifies credentials, and derives from a session what that session may
/// present.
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

    /// A fresh session token: 128 random bits in hex, to go into the cookie.
    pub fn new_token(&self) -> String {
        uuid::Uuid::new_v4().simple().to_string()
    }

    /// How a token is stored and looked up: never the token itself.
    pub fn token_hash(token: &str) -> String {
        hex(Sha256::digest(token.as_bytes()).as_slice())
    }

    /// Fingerprint of the configured credentials. A session is only live
    /// under the credentials it was opened with, so changing the password or
    /// the username ends every session there was.
    pub fn credential(&self) -> String {
        let secret = match &self.password {
            Password::Plain(password) | Password::Argon2Hash(password) => password.as_str(),
        };
        hex(Sha256::digest(format!("{}\0{secret}", self.username).as_bytes()).as_slice())
    }

    /// Token that every page of `session` hands to htmx and to its forms, and
    /// that every state-changing request of the session has to present.
    ///
    /// It is derived from the session and the secret, so a page never shows the
    /// session itself, and another site cannot work it out.
    pub fn csrf_token(&self, session: &str) -> String {
        let Some(mut mac) = self.mac(CSRF_CONTEXT) else {
            // Cannot happen; fail closed.
            return String::new();
        };
        mac.update(session.as_bytes());
        hex(&mac.finalize().into_bytes())
    }

    /// Whether a presented CSRF token is the one `session` warrants.
    pub fn csrf_matches(&self, session: &str, presented: &str) -> bool {
        let expected = self.csrf_token(session);
        !expected.is_empty() && constant_time_eq(expected.as_bytes(), presented.as_bytes())
    }

    /// Whether `supplied` is the admin's password, on its own: what the login
    /// asks together with the username, and what a sensitive change in the
    /// admin area asks again.
    pub fn verify_password(&self, supplied: &str) -> bool {
        match &self.password {
            Password::Plain(expected) => constant_time_eq(supplied.as_bytes(), expected.as_bytes()),
            Password::Argon2Hash(hash) => Argon2::default()
                .verify_password(supplied.as_bytes(), hash.as_str())
                .is_ok(),
        }
    }

    /// Constant-time check of the admin credentials, offloading Argon2id
    /// verification to a blocking thread so it never stalls the async runtime.
    pub async fn verify_login_async(self: &Arc<Self>, username: String, password: String) -> bool {
        if matches!(self.password, Password::Plain(_)) {
            return self.verify_login(&username, &password);
        }
        let sessions = Arc::clone(self);
        tokio::task::spawn_blocking(move || sessions.verify_login(&username, &password))
            .await
            .unwrap_or(false)
    }

    /// Async wrapper around [`Self::verify_password`] that offloads Argon2id
    /// verification to a blocking thread.
    pub async fn verify_password_async(self: &Arc<Self>, supplied: String) -> bool {
        if matches!(self.password, Password::Plain(_)) {
            return self.verify_password(&supplied);
        }
        let sessions = Arc::clone(self);
        tokio::task::spawn_blocking(move || sessions.verify_password(&supplied))
            .await
            .unwrap_or(false)
    }

    /// Keyed hash under the secret, opened with a domain separator. `None`
    /// only if the key were rejected, which HMAC never does for any length.
    fn mac(&self, context: &[u8]) -> Option<Hmac<Sha256>> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.secret).ok()?;
        mac.update(context);
        Some(mac)
    }
}

/// Name the session cookie travels under: the `__Host-` one over https.
pub fn cookie_name(secure: bool) -> &'static str {
    if secure {
        SECURE_SESSION_COOKIE
    } else {
        SESSION_COOKIE
    }
}

/// `Set-Cookie` value that establishes a session.
pub fn login_cookie(token: &str, secure: bool) -> String {
    format!(
        "{}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}",
        cookie_name(secure),
        SESSION_TTL.as_secs(),
        if secure { "; Secure" } else { "" }
    )
}

/// `Set-Cookie` values that end whatever session there is. Both names are
/// cleared: a browser that knew the app over http may still hold the old one.
pub fn logout_cookies(secure: bool) -> [String; 2] {
    [
        format!("{SECURE_SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Secure"),
        format!(
            "{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}",
            if secure { "; Secure" } else { "" }
        ),
    ]
}

/// Extracts the session token from a request's `Cookie` headers, if one is
/// sent. The `__Host-` cookie is preferred when a browser sends both.
pub fn session_token(headers: &HeaderMap) -> Option<String> {
    cookie_value(headers, SECURE_SESSION_COOKIE)
        .or_else(|| cookie_value(headers, SESSION_COOKIE))
        .filter(|token| !token.is_empty())
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|header| header.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(cookie, _)| *cookie == name)
        .map(|(_, value)| value.trim().to_owned())
}

/// Produces a PHC-format Argon2id hash of `password` for `ADMIN_PASSWORD`.
pub fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    Ok(Argon2::default()
        .hash_password(password.as_bytes())?
        .to_string())
}

/// A fresh API key: the prefix and 40 hex characters, 160 random bits.
pub fn new_api_key() -> String {
    format!("{API_KEY_PREFIX}{}", hex(&random_bytes(API_KEY_BYTES)))
}

/// The start of `key`, as the list of keys shows it.
pub fn api_key_shown(key: &str) -> String {
    key.chars().take(API_KEY_SHOWN).collect()
}

/// The key in a request's `Authorization: Bearer <key>` header. `None` when
/// there is no such header, or it carries nothing usable.
pub fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    (!token.is_empty() && token.len() <= MAX_BEARER_CHARS).then(|| token.to_owned())
}

/// `len` unpredictable bytes. None of the dependencies hands out random bytes
/// directly, so four random UUIDs are hashed together: 488 random bits go in,
/// and the first `len` bytes of the digest come out.
pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut material = Vec::with_capacity(64);
    for _ in 0..4 {
        material.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    }
    Sha256::digest(material)[..len].to_vec()
}

/// Compares two secrets without leaking where they differ. Lengths are hidden
/// by comparing digests rather than the bytes themselves.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    Sha256::digest(a)
        .as_slice()
        .ct_eq(Sha256::digest(b).as_slice())
        .into()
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

    fn cookie_header(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, value.parse().expect("valid header value"));
        headers
    }

    #[test]
    fn session_tokens_are_random_and_stored_only_as_a_hash() {
        let sessions = manager();
        let token = sessions.new_token();
        assert_eq!(token.len(), 32, "128 bits in hex");
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(token, sessions.new_token(), "never twice the same");

        let hash = SessionManager::token_hash(&token);
        assert_eq!(hash.len(), 64);
        assert_eq!(hash, SessionManager::token_hash(&token), "stable");
        assert_ne!(hash, SessionManager::token_hash("another token"));
        assert!(!hash.contains(&token), "the token is not in its hash");
    }

    #[test]
    fn credentials_have_a_fingerprint_that_follows_every_change() {
        let sessions = manager();
        let fingerprint = sessions.credential();
        assert_eq!(fingerprint.len(), 64);

        // The same credentials elsewhere give the same fingerprint; any change
        // gives another one, which ends the sessions opened before it.
        assert_eq!(manager().credential(), fingerprint);
        let other_password = SessionManager::new(
            "luigi".into(),
            Password::Plain("something-else".into()),
            b"0123456789abcdef0123456789abcdef".to_vec(),
        );
        assert_ne!(other_password.credential(), fingerprint);
        let other_user = SessionManager::new(
            "admin".into(),
            Password::Plain("hunter2".into()),
            b"0123456789abcdef0123456789abcdef".to_vec(),
        );
        assert_ne!(other_user.credential(), fingerprint);
        // The session secret plays no part: rotating it keeps the logins.
        let other_secret = SessionManager::new(
            "luigi".into(),
            Password::Plain("hunter2".into()),
            b"another-secret-another-secret-00".to_vec(),
        );
        assert_eq!(other_secret.credential(), fingerprint);
    }

    #[test]
    fn session_cookie_carries_the_required_attributes() {
        let cookie = login_cookie("abc123", false);
        assert!(cookie.starts_with("formr_session=abc123;"));
        for attribute in ["Path=/", "HttpOnly", "SameSite=Lax", "Max-Age=2592000"] {
            assert!(cookie.contains(attribute), "{cookie} lacks {attribute}");
        }
        assert!(
            !cookie.contains("Secure"),
            "plain http deployments must omit Secure"
        );
        assert!(!cookie.contains("Domain"), "no Domain: the host alone");

        // Under https the cookie takes the __Host- prefix and is limited to TLS.
        let cookie = login_cookie("abc123", true);
        assert!(cookie.starts_with("__Host-formr_session=abc123;"));
        assert!(cookie.ends_with("; Secure"), "{cookie}");
        assert_eq!(cookie_name(true), SECURE_SESSION_COOKIE);
        assert_eq!(cookie_name(false), SESSION_COOKIE);

        for cookie in logout_cookies(true) {
            assert!(
                cookie.contains("Max-Age=0") && cookie.contains("; Secure"),
                "{cookie}"
            );
        }
        assert_eq!(
            logout_cookies(false)[0],
            "__Host-formr_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Secure"
        );
        assert!(!logout_cookies(false)[1].contains("Secure"));
    }

    #[test]
    fn session_token_is_found_among_other_cookies() {
        let headers = cookie_header("theme=dark; formr_session=abc123 ; other=1");
        assert_eq!(session_token(&headers).as_deref(), Some("abc123"));
        assert!(session_token(&HeaderMap::new()).is_none());

        // The __Host- cookie wins over the old name, and an empty one is none.
        let headers = cookie_header("formr_session=old; __Host-formr_session=new");
        assert_eq!(session_token(&headers).as_deref(), Some("new"));
        assert!(session_token(&cookie_header("formr_session=")).is_none());
    }

    #[test]
    fn csrf_tokens_belong_to_one_session_and_one_secret() {
        let sessions = manager();
        let token = sessions.new_token();
        let csrf = sessions.csrf_token(&token);
        assert_eq!(csrf.len(), 64, "hex of a SHA-256 tag");
        assert!(sessions.csrf_matches(&token, &csrf));

        // Another session has another token, and a token is never accepted for
        // a session but its own.
        let other = sessions.new_token();
        assert_ne!(sessions.csrf_token(&other), csrf);
        assert!(!sessions.csrf_matches(&other, &csrf));

        // Under another secret the same session yields another token.
        let elsewhere = SessionManager::new(
            "luigi".into(),
            Password::Plain("hunter2".into()),
            b"another-secret-another-secret-00".to_vec(),
        );
        assert!(!elsewhere.csrf_matches(&token, &csrf));

        // Nothing presented never matches.
        assert!(!sessions.csrf_matches(&token, ""));
        assert!(!sessions.csrf_matches("", ""));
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
    fn api_keys_are_long_random_and_known_by_their_start() {
        let key = new_api_key();
        assert_eq!(key.len(), API_KEY_PREFIX.len() + API_KEY_BYTES * 2);
        assert!(key.starts_with(API_KEY_PREFIX), "{key}");
        assert!(
            key[API_KEY_PREFIX.len()..]
                .chars()
                .all(|c| c.is_ascii_hexdigit())
        );
        assert_ne!(key, new_api_key(), "never twice the same");

        // The list shows the start of a key, and never enough of it to use.
        let shown = api_key_shown(&key);
        assert!(key.starts_with(&shown));
        assert_eq!(shown.len(), API_KEY_SHOWN);
        assert!(shown.len() < key.len());
        assert_eq!(api_key_shown("short"), "short");
    }

    #[test]
    fn a_bearer_header_yields_its_key_and_nothing_else_does() {
        let mut headers = HeaderMap::new();
        assert!(bearer_token(&headers).is_none(), "no header");
        headers.insert(
            header::AUTHORIZATION,
            "Bearer formr_abc".parse().expect("valid header value"),
        );
        assert_eq!(bearer_token(&headers).as_deref(), Some("formr_abc"));
        // The scheme is written in any case, and spaces around are forgiven.
        headers.insert(
            header::AUTHORIZATION,
            "bearer   formr_abc  ".parse().expect("valid header value"),
        );
        assert_eq!(bearer_token(&headers).as_deref(), Some("formr_abc"));

        for other in ["Basic dXNlcjpwYXNz", "Bearer", "Bearer ", "Token formr_abc"] {
            headers.insert(
                header::AUTHORIZATION,
                other.parse().expect("valid header value"),
            );
            assert!(bearer_token(&headers).is_none(), "{other}");
        }
        // A token too long to be a key is not hashed at all.
        let long = format!("Bearer {}", "x".repeat(MAX_BEARER_CHARS + 1));
        headers.insert(
            header::AUTHORIZATION,
            long.parse().expect("valid header value"),
        );
        assert!(bearer_token(&headers).is_none());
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
}
