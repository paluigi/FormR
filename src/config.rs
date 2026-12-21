//! Environment-derived configuration.
//!
//! Every optional integration (S3 storage, SMTP, Telegram) switches itself off
//! when its variables are missing, and reports which variables would be needed
//! to turn it on.

use anyhow::{Context, anyhow, bail};
use url::Url;

use crate::util::looks_like_email;

/// Shortest accepted length for `SESSION_SECRET`.
pub const MIN_SESSION_SECRET_CHARS: usize = 32;

/// Per-minute attempt budget for the login endpoint. It is independent of the
/// submission budget so a burst of submissions can never lock the admin out.
pub const LOGIN_RATE_LIMIT_PER_MINUTE: u32 = 10;

/// Variables that must all be set to enable S3 storage.
const S3_KEYS: [&str; 4] = [
    "S3_ENDPOINT_URL",
    "S3_BUCKET_NAME",
    "S3_ACCESS_KEY",
    "S3_SECRET_KEY",
];

#[derive(Debug, Clone)]
pub struct AppConfig {
    /// Public origin of the app, used in embed snippets and notification links.
    pub app_url: Url,
    pub port: u16,
    pub database_url: String,
    pub admin_username: String,
    pub admin_password: Password,
    /// HMAC key for signing session cookies.
    pub session_secret: Vec<u8>,
    pub max_upload_bytes: usize,
    pub rate_limit_per_minute: u32,
    pub s3: Option<S3Config>,
    pub smtp: Option<SmtpConfig>,
    pub telegram_bot_token: Option<String>,
    /// Warnings about partially configured services and generated secrets.
    pub notes: Vec<String>,
}

/// How `ADMIN_PASSWORD` is stored: verbatim, or as a PHC-format Argon2 hash.
#[derive(Debug, Clone)]
pub enum Password {
    Plain(String),
    Argon2Hash(String),
}

impl Password {
    /// Values starting with the Argon2 prefix are treated as hashes.
    pub fn parse(raw: &str) -> Password {
        if raw.starts_with("$argon2") {
            Password::Argon2Hash(raw.to_owned())
        } else {
            Password::Plain(raw.to_owned())
        }
    }
}

#[derive(Debug, Clone)]
pub struct S3Config {
    pub endpoint_url: String,
    pub region: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub force_path_style: bool,
}

#[derive(Debug, Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    /// `true` for implicit TLS (port 465), `false` for STARTTLS (port 587).
    pub secure: bool,
    /// Username and password, present only when both are set.
    pub credentials: Option<(String, String)>,
    pub from_address: String,
    pub from_name: Option<String>,
}

impl AppConfig {
    /// Reads the configuration from the process environment.
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_lookup(|key| {
            std::env::var(key)
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        })
    }

    /// Builds a configuration from a key lookup, which lets tests avoid
    /// mutating the process environment. Empty values count as unset.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let mut notes = Vec::new();

        let app_url = parse_origin_url(
            "APP_URL",
            &lookup("APP_URL").unwrap_or_else(|| "http://localhost:8080".to_owned()),
        )?;
        let port = parse_int(&lookup, "PORT", 8080u16)?;
        let database_url =
            lookup("DATABASE_URL").unwrap_or_else(|| "sqlite:///data/forms.db?mode=rwc".to_owned());
        let max_upload_bytes = parse_int(&lookup, "MAX_UPLOAD_SIZE_MB", 25usize)? * 1024 * 1024;
        if max_upload_bytes == 0 {
            bail!("MAX_UPLOAD_SIZE_MB must be at least 1");
        }
        let rate_limit_per_minute = parse_int(&lookup, "RATE_LIMIT_PER_MINUTE", 10u32)?;
        if rate_limit_per_minute == 0 {
            bail!("RATE_LIMIT_PER_MINUTE must be at least 1");
        }

        let admin_username = lookup("ADMIN_USERNAME").context("ADMIN_USERNAME must be set")?;
        let admin_password = lookup("ADMIN_PASSWORD").context("ADMIN_PASSWORD must be set")?;
        let admin_password = Password::parse(&admin_password);

        let session_secret = match lookup("SESSION_SECRET") {
            None => {
                notes.push(
                    "SESSION_SECRET is not set; a random secret is being used, so logins do not survive restarts"
                        .to_owned(),
                );
                random_secret()
            }
            Some(raw) if raw.chars().count() < MIN_SESSION_SECRET_CHARS => {
                bail!("SESSION_SECRET must be at least {MIN_SESSION_SECRET_CHARS} characters long")
            }
            Some(raw) => raw.into_bytes(),
        };

        let s3 = match require_all(&lookup, S3_KEYS) {
            Some([endpoint_url, bucket, access_key, secret_key]) => Some(S3Config {
                endpoint_url: parse_endpoint_url("S3_ENDPOINT_URL", &endpoint_url)?,
                region: lookup("S3_REGION").unwrap_or_else(|| "us-east-1".to_owned()),
                bucket,
                access_key,
                secret_key,
                force_path_style: parse_bool(&lookup, "S3_FORCE_PATH_STYLE", true)?,
            }),
            None => {
                if S3_KEYS.iter().any(|key| lookup(key).is_some()) {
                    notes.push(format!(
                        "S3 storage is off: {} must all be set",
                        S3_KEYS.join(", ")
                    ));
                }
                None
            }
        };

        let smtp = match lookup("SMTP_HOST") {
            None => None,
            Some(host) => {
                let port_raw = lookup("SMTP_PORT");
                let secure = match lookup("SMTP_SECURE") {
                    Some(_) => parse_bool(&lookup, "SMTP_SECURE", false)?,
                    // Without an explicit switch, infer TLS from the port.
                    None => port_raw.as_deref() == Some("465"),
                };
                let port = match &port_raw {
                    Some(raw) => raw
                        .parse::<u16>()
                        .with_context(|| format!("SMTP_PORT must be a port number, got {raw:?}"))?,
                    None if secure => 465,
                    None => 587,
                };
                let credentials = match (lookup("SMTP_USER"), lookup("SMTP_PASSWORD")) {
                    (Some(user), Some(password)) => Some((user, password)),
                    (None, None) => None,
                    _ => {
                        notes.push(
                            "only one of SMTP_USER and SMTP_PASSWORD is set; SMTP authentication is off"
                                .to_owned(),
                        );
                        None
                    }
                };
                match lookup("MAIL_FROM") {
                    Some(from_address) if looks_like_email(&from_address) => Some(SmtpConfig {
                        host,
                        port,
                        secure,
                        credentials,
                        from_address,
                        from_name: lookup("MAIL_FROM_NAME"),
                    }),
                    Some(_) => bail!("MAIL_FROM must be a single email address"),
                    None => {
                        notes.push(
                            "email notifications are off: SMTP_HOST is set but MAIL_FROM is not"
                                .to_owned(),
                        );
                        None
                    }
                }
            }
        };

        let telegram_bot_token = match lookup("TELEGRAM_BOT_TOKEN") {
            Some(token) if is_bot_token(&token) => Some(token),
            Some(_) => {
                bail!(
                    "TELEGRAM_BOT_TOKEN does not look like a bot token (expected <digits>:<secret>)"
                )
            }
            None => None,
        };

        Ok(Self {
            app_url,
            port,
            database_url,
            admin_username,
            admin_password,
            session_secret,
            max_upload_bytes,
            rate_limit_per_minute,
            s3,
            smtp,
            telegram_bot_token,
            notes,
        })
    }

    /// `APP_URL` without its trailing slash, e.g. `https://forms.example.com`.
    pub fn base_url(&self) -> &str {
        self.app_url.as_str().trim_end_matches('/')
    }

    /// Whether cookies must be sent over TLS only, i.e. when `APP_URL` is https.
    pub fn secure_cookies(&self) -> bool {
        self.app_url.scheme() == "https"
    }

    /// Admin link to a submission, as included in notifications.
    pub fn submission_url(&self, submission_id: &str) -> String {
        format!("{}/admin/submissions/{submission_id}", self.base_url())
    }

    /// The first configuration warning that starts with `prefix`,
    /// compared case-insensitively.
    pub fn note_starting_with(&self, prefix: &str) -> Option<&str> {
        let prefix = prefix.to_ascii_lowercase();
        self.notes
            .iter()
            .map(String::as_str)
            .find(|note| note.to_ascii_lowercase().starts_with(&prefix))
    }
}

fn parse_origin_url(name: &str, raw: &str) -> anyhow::Result<Url> {
    let url =
        Url::parse(raw).with_context(|| format!("{name} must be a valid URL, got {raw:?}"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        bail!("{name} must be an http(s) origin such as https://forms.example.com");
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        bail!("{name} must be a bare origin without a path, query or fragment");
    }
    Ok(url)
}

fn parse_endpoint_url(name: &str, raw: &str) -> anyhow::Result<String> {
    let url =
        Url::parse(raw).with_context(|| format!("{name} must be a valid URL, got {raw:?}"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        bail!("{name} must be an http(s) URL such as https://s3.example.com");
    }
    Ok(raw.trim_end_matches('/').to_owned())
}

fn parse_int<T: std::str::FromStr>(
    lookup: &impl Fn(&str) -> Option<String>,
    key: &str,
    default: T,
) -> anyhow::Result<T> {
    match lookup(key) {
        None => Ok(default),
        Some(raw) => raw
            .parse::<T>()
            .map_err(|_| anyhow!("{key} must be a whole number, got {raw:?}")),
    }
}

fn parse_bool(
    lookup: &impl Fn(&str) -> Option<String>,
    key: &str,
    default: bool,
) -> anyhow::Result<bool> {
    match lookup(key) {
        None => Ok(default),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => bail!("{key} must be true or false, got {raw:?}"),
        },
    }
}

/// Returns every value when all `keys` are set, otherwise `None`.
fn require_all<const N: usize>(
    lookup: &impl Fn(&str) -> Option<String>,
    keys: [&str; N],
) -> Option<[String; N]> {
    let mut values = Vec::with_capacity(N);
    for key in keys {
        values.push(lookup(key)?);
    }
    values.try_into().ok()
}

fn is_bot_token(token: &str) -> bool {
    let Some((id, secret)) = token.split_once(':') else {
        return false;
    };
    !id.is_empty()
        && id.chars().all(|c| c.is_ascii_digit())
        && !secret.is_empty()
        && secret
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

fn random_secret() -> Vec<u8> {
    let mut secret = Vec::with_capacity(64);
    for _ in 0..2 {
        secret.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    }
    secret
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup<'a>(values: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |key| {
            values
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    const REQUIRED: [(&str, &str); 2] =
        [("ADMIN_USERNAME", "luigi"), ("ADMIN_PASSWORD", "hunter2")];

    #[test]
    fn defaults_apply_when_only_credentials_are_set() {
        let config = AppConfig::from_lookup(lookup(&REQUIRED)).expect("config parses");
        assert_eq!(config.app_url.as_str(), "http://localhost:8080/");
        assert_eq!(config.base_url(), "http://localhost:8080");
        assert_eq!(config.port, 8080);
        assert_eq!(config.database_url, "sqlite:///data/forms.db?mode=rwc");
        assert_eq!(config.max_upload_bytes, 25 * 1024 * 1024);
        assert_eq!(config.rate_limit_per_minute, 10);
        assert!(config.s3.is_none());
        assert!(config.smtp.is_none());
        assert!(config.telegram_bot_token.is_none());
        assert!(!config.secure_cookies());
        assert_eq!(config.notes.len(), 1, "ephemeral secret is announced");
    }

    #[test]
    fn https_app_url_enables_secure_cookies_and_links() {
        let config = AppConfig::from_lookup(lookup(&[
            ("APP_URL", "https://forms.example.com/"),
            ("SESSION_SECRET", "0123456789abcdef0123456789abcdef"),
            REQUIRED[0],
            REQUIRED[1],
        ]))
        .expect("config parses");
        assert!(config.secure_cookies());
        assert_eq!(
            config.submission_url("abc"),
            "https://forms.example.com/admin/submissions/abc"
        );
        assert!(config.notes.is_empty());
    }

    #[test]
    fn s3_requires_every_variable_and_defaults_to_path_style() {
        let partial = [
            ("S3_ENDPOINT_URL", "https://s3.example.com"),
            REQUIRED[0],
            REQUIRED[1],
        ];
        let config = AppConfig::from_lookup(lookup(&partial)).expect("config parses");
        assert!(config.s3.is_none());
        assert_eq!(config.notes.len(), 2, "missing S3 variables are reported");

        let config = AppConfig::from_lookup(lookup(&[
            ("S3_ENDPOINT_URL", "https://s3.example.com/"),
            ("S3_BUCKET_NAME", "forms"),
            ("S3_ACCESS_KEY", "key"),
            ("S3_SECRET_KEY", "secret"),
            REQUIRED[0],
            REQUIRED[1],
        ]))
        .expect("config parses");
        let s3 = config.s3.expect("s3 configured");
        assert_eq!(s3.endpoint_url, "https://s3.example.com");
        assert_eq!(s3.region, "us-east-1");
        assert!(s3.force_path_style);

        let config = AppConfig::from_lookup(lookup(&[
            ("S3_ENDPOINT_URL", "ftp://s3.example.com"),
            ("S3_BUCKET_NAME", "forms"),
            ("S3_ACCESS_KEY", "key"),
            ("S3_SECRET_KEY", "secret"),
            REQUIRED[0],
            REQUIRED[1],
        ]));
        assert!(config.is_err(), "non-http endpoint is rejected");
    }

    #[test]
    fn smtp_mode_follows_port_unless_told_otherwise() {
        let base = [
            ("SMTP_HOST", "smtp.example.com"),
            ("MAIL_FROM", "forms@example.com"),
            REQUIRED[0],
            REQUIRED[1],
        ];
        let config = AppConfig::from_lookup(lookup(&base)).expect("config parses");
        let smtp = config.smtp.expect("smtp configured");
        assert_eq!(
            (smtp.port, smtp.secure),
            (587, false),
            "STARTTLS is the default"
        );

        let config = AppConfig::from_lookup(lookup(&[
            ("SMTP_HOST", "smtp.example.com"),
            ("SMTP_PORT", "465"),
            ("MAIL_FROM", "forms@example.com"),
            REQUIRED[0],
            REQUIRED[1],
        ]))
        .expect("config parses");
        assert!(
            config.smtp.expect("smtp configured").secure,
            "465 implies TLS"
        );

        let config = AppConfig::from_lookup(lookup(&[
            ("SMTP_HOST", "smtp.example.com"),
            ("SMTP_PORT", "2525"),
            ("SMTP_SECURE", "TRUE"),
            ("MAIL_FROM", "forms@example.com"),
            REQUIRED[0],
            REQUIRED[1],
        ]))
        .expect("config parses");
        let smtp = config.smtp.expect("smtp configured");
        assert_eq!((smtp.port, smtp.secure), (2525, true));
        assert!(smtp.credentials.is_none());
    }

    #[test]
    fn smtp_without_sender_is_disabled_with_a_note() {
        let config = AppConfig::from_lookup(lookup(&[
            ("SMTP_HOST", "smtp.example.com"),
            REQUIRED[0],
            REQUIRED[1],
        ]))
        .expect("config parses");
        assert!(config.smtp.is_none());
        assert!(config.notes.iter().any(|note| note.contains("MAIL_FROM")));
    }

    #[test]
    fn argon2_hashes_are_recognised_by_prefix() {
        let config = AppConfig::from_lookup(lookup(&[
            ("ADMIN_USERNAME", "luigi"),
            (
                "ADMIN_PASSWORD",
                "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA",
            ),
        ]))
        .expect("config parses");
        assert!(matches!(config.admin_password, Password::Argon2Hash(_)));
    }

    #[test]
    fn invalid_values_fail_fast() {
        let cases: Vec<Vec<(&str, &str)>> = vec![
            vec![REQUIRED[0], REQUIRED[1], ("APP_URL", "forms.example.com")],
            vec![REQUIRED[0], REQUIRED[1], ("APP_URL", "https://x.com/forms")],
            vec![REQUIRED[0], REQUIRED[1], ("PORT", "eighty")],
            vec![REQUIRED[0], REQUIRED[1], ("MAX_UPLOAD_SIZE_MB", "0")],
            vec![REQUIRED[0], REQUIRED[1], ("RATE_LIMIT_PER_MINUTE", "0")],
            vec![REQUIRED[0], REQUIRED[1], ("SESSION_SECRET", "short")],
            vec![REQUIRED[0], REQUIRED[1], ("TELEGRAM_BOT_TOKEN", "nope")],
        ];
        for case in cases {
            let result = AppConfig::from_lookup(lookup(&case));
            let error = result.expect_err("invalid configuration must be rejected");
            assert!(!error.to_string().is_empty());
        }
        assert!(
            AppConfig::from_lookup(lookup(&[])).is_err(),
            "credentials are required"
        );
    }
}
