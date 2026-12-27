//! Time-based one-time codes (RFC 6238), the kind authenticator apps show, with
//! the secret in the form those apps take and the QR code that carries it.
//!
//! Both the code and the QR code are worked out here: the secret is never sent
//! to a third party to be turned into a picture.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::auth::constant_time_eq;
use crate::util::{base64, hex};

type HmacSha1 = Hmac<Sha1>;

/// Digits in a code.
const DIGITS: u32 = 6;

/// Seconds a code is good for.
pub const PERIOD: u64 = 30;

/// Steps of slack either side, for a phone whose clock is a little off.
const SKEW: u64 = 1;

/// Bytes in a secret: 160 bits, the length of the RFC's own SHA-1 examples.
pub const SECRET_BYTES: usize = 20;

/// One-time codes handed out when two-factor authentication is switched on.
pub const BACKUP_CODES: usize = 10;

/// Most characters a code may have: six digits, or a backup code with its dash.
pub const MAX_CODE_CHARS: usize = 20;

/// Blank modules the QR standard wants around a code, drawn into the picture
/// so that it scans on any background.
const QUIET_MODULES: usize = 4;

/// The letters of base32, RFC 4648.
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Two-factor authentication as it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TwoFactor {
    /// Never set up, or switched off.
    Off,
    /// A secret is ready and waits for the code that proves it was scanned.
    Pending { secret: String },
    /// On: the secret, and a hash for every backup code not used yet.
    On { secret: String, backup: Vec<String> },
}

/// Seconds since the epoch, for the code of this moment.
pub fn now() -> u64 {
    OffsetDateTime::now_utc().unix_timestamp().max(0) as u64
}

/// A fresh secret: 160 random bits, the length of the RFC's own SHA-1
/// examples.
pub fn generate_secret() -> Vec<u8> {
    crate::auth::random_bytes(SECRET_BYTES)
}

/// The code for the secret at `now`, as a string of [`DIGITS`] digits.
pub fn code(secret: &[u8], now: u64) -> String {
    code_at(secret, now, DIGITS)
}

fn code_at(secret: &[u8], instant: u64, digits: u32) -> String {
    let Ok(mut mac) = HmacSha1::new_from_slice(secret) else {
        // HMAC takes a key of any length, so this cannot happen.
        return String::new();
    };
    mac.update(&(instant / PERIOD).to_be_bytes());
    let digest = mac.finalize().into_bytes();
    // Dynamic truncation: the low four bits of the last byte say where in the
    // rest a 31-bit number starts.
    let offset = usize::from(digest[19] & 0x0f);
    let number = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    format!(
        "{:0width$}",
        number % 10u32.pow(digits),
        width = digits as usize
    )
}

/// The time step `given` matches for the base32 `secret` at `now` (this step
/// or one either side), or `None` when it does not match.
pub fn matching_step(secret: &str, given: &str, now: u64) -> Option<u64> {
    if !is_well_formed(given, DIGITS) {
        return None;
    }
    let secret = base32_decode(secret)?;
    let step = now / PERIOD;
    (step.saturating_sub(SKEW)..=step.saturating_add(SKEW)).find(|nearby| {
        constant_time_eq(
            code_at(&secret, nearby * PERIOD, DIGITS).as_bytes(),
            given.as_bytes(),
        )
    })
}

/// Like [`matching_step`], but rejects any step that is not strictly after
/// `last_step`, so that a code cannot be replayed within the skew window
/// (RFC 6238 §5.2).
pub fn matching_step_after(
    secret: &str,
    given: &str,
    now: u64,
    last_step: Option<u64>,
) -> Option<u64> {
    matching_step(secret, given, now).filter(|step| last_step.is_none_or(|prev| *step > prev))
}

/// Whether `given` is a valid code for the secret, as stored in base32, at
/// `now`: this step's code or the one before or after.
pub fn code_matches(secret: &str, given: &str, now: u64) -> bool {
    matching_step(secret, given, now).is_some()
}

/// Only digits, and exactly as many as a code has.
fn is_well_formed(given: &str, digits: u32) -> bool {
    given.len() == digits as usize && given.bytes().all(|byte| byte.is_ascii_digit())
}

/// RFC 4648 base32, without padding: the form every authenticator app takes.
pub fn base32_encode(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len().div_ceil(5) * 8);
    for group in bytes.chunks(5) {
        // The group as one big number, pushed to the left edge of a word.
        let mut buffer = 0u64;
        for (index, byte) in group.iter().enumerate() {
            buffer |= u64::from(*byte) << (32 - 8 * index);
        }
        for symbol in 0..(group.len() * 8).div_ceil(5) {
            encoded.push(ALPHABET[(buffer >> (35 - 5 * symbol) & 0x1f) as usize] as char);
        }
    }
    encoded
}

/// Reads what [`base32_encode`] wrote: letters of the alphabet only, in either
/// case, with no digit left over at the end.
pub fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut buffer = 0u64;
    let mut bits = 0u32;
    let mut decoded = Vec::new();
    for symbol in text.bytes() {
        let value = ALPHABET
            .iter()
            .position(|letter| letter.eq_ignore_ascii_case(&symbol))?;
        buffer = (buffer << 5) | value as u64;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            decoded.push((buffer >> bits) as u8);
        }
    }
    // Fewer than five bits may be left over, and they have to be zero.
    (bits < 5 && buffer & ((1 << bits) - 1) == 0 && !decoded.is_empty()).then_some(decoded)
}

/// New backup codes, five and five hex digits around a dash: short enough to
/// type, and different from a six-digit code.
pub fn generate_backup_codes() -> Vec<String> {
    (0..BACKUP_CODES)
        .map(|_| {
            // The first ten hex digits of a UUID carry no version or variant
            // bits: all forty are random.
            let uuid = uuid::Uuid::new_v4().simple().to_string();
            format!("{}-{}", &uuid[..5], &uuid[5..10])
        })
        .collect()
}

/// A backup code as it is compared: case, dashes and spaces do not matter.
pub fn normalize_backup_code(code: &str) -> String {
    code.trim()
        .chars()
        .filter(|character| !matches!(character, '-' | ' '))
        .flat_map(char::to_lowercase)
        .collect()
}

/// How a backup code is kept: never the code itself.
pub fn backup_hash(code: &str) -> String {
    hex(Sha256::digest(normalize_backup_code(code).as_bytes()).as_slice())
}

/// The address an authenticator app reads off the QR code.
pub fn uri(issuer: &str, account: &str, secret: &str) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={PERIOD}",
        percent_encode(issuer),
        percent_encode(account),
        secret,
        percent_encode(issuer)
    )
}

/// Percent-encoding of everything but the characters a URI keeps as they are.
fn percent_encode(text: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push('%');
            encoded.push(HEX[usize::from(byte >> 4)] as char);
            encoded.push(HEX[usize::from(byte & 0x0f)] as char);
        }
    }
    encoded
}

/// The QR code for `data`, as a small drawing in SVG: one white square, the
/// blank frame included, and one black path over it.
pub fn qr_svg(data: &str) -> qrcode::QrResult<String> {
    let code = qrcode::QrCode::new(data.as_bytes())?;
    let modules = code.to_colors();
    let width = modules.len().isqrt();
    let mut dark = Vec::new();
    for (index, color) in modules.iter().enumerate() {
        if *color == qrcode::Color::Dark {
            dark.push(format!("M{} {}h1v1h-1z", index % width, index / width));
        }
    }
    let size = width + 2 * QUIET_MODULES;
    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {size} {size}\" \
         shape-rendering=\"crispEdges\">\
         <rect width=\"{size}\" height=\"{size}\" fill=\"#fff\"/>\
         <path transform=\"translate({QUIET_MODULES} {QUIET_MODULES})\" fill=\"#000\" \
         d=\"{}\"/></svg>",
        dark.join("")
    ))
}

/// The QR code for `data` as the `src` of an `<img>`: the SVG in base64.
pub fn qr_data_url(data: &str) -> qrcode::QrResult<String> {
    Ok(format!(
        "data:image/svg+xml;base64,{}",
        base64(qr_svg(data)?.as_bytes())
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The secret of the RFC's own examples, in ASCII.
    const RFC_SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn codes_match_the_rfc_6238_examples() {
        for (time, expected) in [
            (59u64, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20_000_000_000, "65353130"),
            (2_760_000_000, "76097376"),
        ] {
            assert_eq!(code_at(RFC_SECRET, time, 8), expected, "at {time}");
        }
        // The same numbers, keeping only the last six of the eight digits.
        assert_eq!(code(RFC_SECRET, 59), "287082");
        assert_eq!(code(RFC_SECRET, 1111111109), "081804");

        // A code lives for its step and no longer.
        let start = (1_700_000_000 / PERIOD) * PERIOD;
        let this_step = code(RFC_SECRET, start);
        assert_eq!(code(RFC_SECRET, start + PERIOD - 1), this_step);
        assert_ne!(code(RFC_SECRET, start + PERIOD), this_step);
    }

    #[test]
    fn a_code_is_accepted_for_its_own_step_and_one_either_side() {
        let secret = base32_encode(RFC_SECRET);
        let now = 1_700_000_013;
        let current = code(RFC_SECRET, now);
        let before = code(RFC_SECRET, now - PERIOD);
        let after = code(RFC_SECRET, now + PERIOD);

        assert!(code_matches(&secret, &current, now));
        assert!(code_matches(&secret, &before, now), "a slow phone");
        assert!(code_matches(&secret, &after, now), "a fast phone");
        assert!(!code_matches(
            &secret,
            &code(RFC_SECRET, now - 2 * PERIOD),
            now
        ));
        assert!(!code_matches(
            &secret,
            &code(RFC_SECRET, now + 2 * PERIOD),
            now
        ));

        // Only the code as the app shows it: six digits, nothing around them.
        assert!(!code_matches(&secret, &format!(" {current}"), now));
        assert!(!code_matches(&secret, &format!("{current}\n"), now));
        assert!(!code_matches(&secret, "12345", now));
        assert!(!code_matches(&secret, "1234567", now));
        assert!(!code_matches(&secret, "abcdef", now));
        assert!(!code_matches(&secret, "", now));
        // A secret that cannot be read matches nothing.
        assert!(!code_matches("not base32!", &current, now));
        assert!(!code_matches("", &current, now));

        // Replay protection rejects the same or an earlier step.
        let step = matching_step(&secret, &current, now).expect("current matches");
        assert_eq!(
            matching_step_after(&secret, &current, now, None),
            Some(step)
        );
        assert_eq!(
            matching_step_after(&secret, &current, now, Some(step)),
            None,
            "same step cannot be replayed"
        );
        assert_eq!(
            matching_step_after(&secret, &before, now, Some(step)),
            None,
            "earlier step cannot be replayed"
        );
        assert_eq!(
            matching_step_after(&secret, &after, now, Some(step)),
            Some(step + 1),
            "next step is accepted"
        );
    }

    #[test]
    fn base32_follows_rfc_4648_without_its_padding() {
        for (bytes, expected) in [
            (&b""[..], ""),
            (b"f", "MY"),
            (b"fo", "MZXQ"),
            (b"foo", "MZXW6"),
            (b"foob", "MZXW6YQ"),
            (b"fooba", "MZXW6YTB"),
            (b"foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(base32_encode(bytes), expected);
            if bytes.is_empty() {
                // Nothing in, and nothing out: not even an empty secret.
                assert_eq!(base32_decode(expected), None);
            } else {
                assert_eq!(base32_decode(expected).as_deref(), Some(bytes));
            }
        }

        // Every length round-trips, and the case does not matter on the way in.
        assert_eq!(base32_decode(""), None);
        for length in 1..=40usize {
            let source = vec![length as u8; length];
            let encoded = base32_encode(&source);
            assert_eq!(encoded.len(), (length * 8).div_ceil(5));
            assert_eq!(base32_decode(&encoded), Some(source.clone()));
            assert_eq!(base32_decode(&encoded.to_ascii_lowercase()), Some(source));
        }

        // Anything else is refused, down to a digit left over at the end.
        assert_eq!(base32_decode("MZ1"), None, "1 is not in the alphabet");
        assert_eq!(base32_decode("MZ=").map(|_| ()), None, "no padding");
        assert_eq!(base32_decode("MY======"), None);
        assert_eq!(base32_decode("M Y"), None);
        assert_eq!(base32_decode("MZX"), None, "15 bits: a digit too many");
        assert_eq!(base32_decode("MZY"), None, "leftover bits not zero");
        assert_eq!(
            base32_decode("MYA"),
            None,
            "a zero digit left over is still a digit left over"
        );
    }

    #[test]
    fn secrets_are_random_and_encoding_makes_32_letters() {
        let first = generate_secret();
        let second = generate_secret();
        assert_eq!(first.len(), SECRET_BYTES);
        assert_ne!(first, second);
        assert_ne!(base32_encode(&first), base32_encode(&second));

        // 160 bits are a whole number of five-bit letters: no padding needed.
        let encoded = base32_encode(&first);
        assert_eq!(encoded.len(), 32);
        assert!(encoded.bytes().all(|byte| ALPHABET.contains(&byte)));
        assert_eq!(base32_decode(&encoded).as_deref(), Some(first.as_slice()));
    }

    #[test]
    fn backup_codes_are_ten_short_and_hashed() {
        let codes = generate_backup_codes();
        assert_eq!(codes.len(), BACKUP_CODES);
        let mut seen = std::collections::HashSet::new();
        for code in &codes {
            assert_eq!(code.len(), 11, "{code}");
            let (head, tail) = code.split_once('-').expect("a dash in the middle");
            assert_eq!(head.len(), 5);
            assert_eq!(tail.len(), 5);
            assert!(
                code.bytes()
                    .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
            );
            assert!(seen.insert(code), "never the same code twice");
            assert_eq!(normalize_backup_code(code), format!("{head}{tail}"));
        }

        // However it is typed, a code hashes to the same thing.
        let code = &codes[0];
        let hash = backup_hash(code);
        assert_eq!(hash.len(), 64);
        assert_eq!(backup_hash(&code.to_ascii_uppercase()), hash);
        assert_eq!(backup_hash(&format!(" {} ", code)), hash);
        assert_eq!(backup_hash(&code.replace('-', "")), hash);
        assert_eq!(backup_hash(&code.replace('-', " ")), hash);
        assert_ne!(backup_hash(&codes[1]), hash);
        assert!(!hash.contains(code), "the code is not in its hash");
    }

    #[test]
    fn the_uri_is_what_authenticator_apps_read() {
        let uri = uri("Luigi's Forms", "luigi", "JBSWY3DPEHPK3PXP");
        assert_eq!(
            uri,
            "otpauth://totp/Luigi%27s%20Forms:luigi?secret=JBSWY3DPEHPK3PXP\
             &issuer=Luigi%27s%20Forms&algorithm=SHA1&digits=6&period=30"
        );

        // Letters a URI keeps stay as they are; anything else is escaped, by
        // its UTF-8 bytes.
        assert_eq!(percent_encode("aZ0-._~"), "aZ0-._~");
        assert_eq!(percent_encode(":"), "%3A");
        assert_eq!(percent_encode("é"), "%C3%A9");
        assert_eq!(percent_encode("\n"), "%0A");
        assert_eq!(percent_encode(""), "");
    }

    #[test]
    fn the_qr_code_draws_every_dark_module_inside_a_white_frame() {
        let uri = uri("FormR", "luigi", "JBSWY3DPEHPK3PXP");
        let svg = qr_svg(&uri).expect("the URI fits a QR code");
        let code = qrcode::QrCode::new(uri.as_bytes()).expect("the same code");
        let modules = code.to_colors();
        let width = modules.len().isqrt();
        let dark = modules
            .iter()
            .filter(|color| **color == qrcode::Color::Dark)
            .count();
        assert!(dark > 100, "a code of some substance");

        let size = width + 2 * QUIET_MODULES;
        assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
        assert!(svg.ends_with("</svg>"));
        assert!(svg.contains(&format!("viewBox=\"0 0 {size} {size}\"")));
        assert!(svg.contains(&format!(
            "<rect width=\"{size}\" height=\"{size}\" fill=\"#fff\"/>"
        )));
        assert!(svg.contains(&format!("translate({QUIET_MODULES} {QUIET_MODULES})")));
        assert_eq!(svg.matches('M').count(), dark, "one square per dark module");

        // Every module sits inside the frame, and none is repeated.
        let path = svg
            .split("d=\"")
            .nth(1)
            .and_then(|rest| rest.split_once('"'))
            .map(|(path, _)| path)
            .expect("a path with a d attribute");
        let mut seen = std::collections::HashSet::new();
        for square in path.split('z').filter(|square| !square.is_empty()) {
            let (x, y) = square
                .strip_prefix('M')
                .and_then(|rest| rest.strip_suffix("h1v1h-1"))
                .and_then(|rest| rest.split_once(' '))
                .unwrap_or_else(|| panic!("a square, not {square:?}"));
            let (x, y): (usize, usize) = (x.parse().expect("number"), y.parse().expect("number"));
            assert!(x < width && y < width);
            assert!(seen.insert((x, y)));
        }

        // The data URL carries exactly this drawing.
        let url = qr_data_url(&uri).expect("the URI fits a QR code");
        let body = url
            .strip_prefix("data:image/svg+xml;base64,")
            .expect("prefix");
        assert_eq!(base64(svg.as_bytes()), body);
        assert!(!url.contains('<'), "nothing in it for a browser to parse");
    }
}
