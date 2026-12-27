//! Small helpers shared across modules.

use std::borrow::Cow;

use time::macros::format_description;
use time::{OffsetDateTime, SignedDuration, format_description::FormatItem};

/// Splits a comma- or newline-separated list into trimmed, non-empty items.
pub fn split_list(input: &str) -> Vec<String> {
    input
        .split([',', '\n', '\r'])
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Splits a list typed one item per line into trimmed, non-empty items.
///
/// Used for options, which may contain commas.
pub fn split_lines(input: &str) -> Vec<String> {
    input
        .split(['\n', '\r'])
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Lowercase hexadecimal encoding of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Standard base64 encoding of `bytes`, as used by `Content-Security-Policy` hashes.
pub fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// How [`now`] writes a moment: to the second, in UTC. The width never
/// changes, so stored timestamps sort correctly as text.
const TIMESTAMP: &[FormatItem<'static>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z");

/// Current time as a fixed-width UTC timestamp, e.g. `2026-12-20T10:11:12Z`.
pub fn now() -> String {
    timestamp(OffsetDateTime::now_utc())
}

/// The time `ago` from now, in the format of [`now`].
pub fn now_minus(ago: std::time::Duration) -> String {
    timestamp(OffsetDateTime::now_utc() - delta(ago))
}

/// The time `later` from now, in the format of [`now`].
pub fn now_plus(later: std::time::Duration) -> String {
    timestamp(OffsetDateTime::now_utc() + delta(later))
}

/// `time` in the format of [`now`], whatever its offset: to the second, in
/// UTC. A moment given in another offset than the stored ones would not
/// compare right as text.
pub fn timestamp(time: OffsetDateTime) -> String {
    time.to_utc().format(TIMESTAMP).unwrap_or_default()
}

/// A span of time, as `time` counts it. One too long to count is none.
fn delta(duration: std::time::Duration) -> SignedDuration {
    SignedDuration::try_from(duration).unwrap_or_default()
}

/// Truncates `text` to at most `max_chars`, appending an ellipsis when cut.
pub fn truncate(text: &str, max_chars: usize) -> Cow<'_, str> {
    if text.chars().count() <= max_chars {
        return Cow::Borrowed(text);
    }
    let end = text
        .char_indices()
        .nth(max_chars)
        .map_or(text.len(), |(idx, _)| idx);
    Cow::Owned(format!("{}…", &text[..end]))
}

/// Whether `text` has a character that does not show as itself: a control
/// character, or an invisible mark that changes which way the text reads and
/// so can make a label say something other than what is stored.
///
/// With `line_breaks` a line feed is allowed, for the few texts that run over
/// more than one line.
pub fn has_invisible(text: &str, line_breaks: bool) -> bool {
    text.chars().any(|character| {
        if line_breaks && character == '\n' {
            return false;
        }
        character.is_control() || is_direction_mark(character)
    })
}

/// The embedding, override and isolate controls of the bidirectional
/// algorithm, in the ranges reserved for them: the ones that reorder
/// everything after them.
fn is_direction_mark(character: char) -> bool {
    matches!(character, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Human-readable byte size, e.g. `12.3 KB`.
pub fn human_size(bytes: i64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes.max(0) as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Reduces a client-supplied filename to an ASCII token that is safe inside a storage key.
pub fn sanitize_filename(name: &str) -> String {
    const MAX_CHARS: usize = 120;

    // `rsplit` always yields at least one item, so this cannot actually be empty.
    let base = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();

    let bounded = if cleaned.chars().count() > MAX_CHARS {
        let ext_start = cleaned
            .rfind('.')
            .filter(|&i| i > 0 && cleaned.len() - i <= 16);
        let (stem, ext) = match ext_start {
            Some(i) => (&cleaned[..i], &cleaned[i..]),
            None => (cleaned.as_str(), ""),
        };
        let keep = MAX_CHARS.saturating_sub(ext.chars().count());
        let stem: String = stem.chars().take(keep).collect();
        format!("{stem}{ext}")
    } else {
        cleaned
    };

    let meaningful = bounded.trim_matches('.');
    if meaningful.is_empty() {
        "file".to_owned()
    } else {
        bounded
    }
}

/// Escapes text for interpolation into an HTML document or attribute value.
pub fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Turns a title into a lowercase ASCII slug usable in file names.
pub fn slugify(text: &str) -> String {
    let mut slug = String::with_capacity(text.len());
    let mut dash_pending = false;
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            if dash_pending && !slug.is_empty() {
                slug.push('-');
            }
            dash_pending = false;
            slug.push(c.to_ascii_lowercase());
        } else {
            dash_pending = true;
        }
    }
    slug
}

/// Loosely checks that `value` is an email address (`local@domain.tld`).
pub fn looks_like_email(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    let domain = domain.strip_prefix('[').unwrap_or(domain);
    !local.is_empty()
        && !local.ends_with('.')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !value.chars().any(char::is_whitespace)
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::format_description::well_known::Rfc3339;
    use time::macros::datetime;

    #[test]
    fn timestamps_have_a_fixed_width_down_to_the_second() {
        // The example in the documentation of `now`.
        assert_eq!(
            timestamp(datetime!(2026-12-20 10:11:12 UTC)),
            "2026-12-20T10:11:12Z"
        );
        // The turn of a year: its last second and the first of the next.
        assert_eq!(
            timestamp(datetime!(2026-12-31 23:59:59 UTC)),
            "2026-12-31T23:59:59Z"
        );
        assert_eq!(
            timestamp(datetime!(2027-01-01 00:00:00 UTC)),
            "2027-01-01T00:00:00Z"
        );
        // The same moment in another offset and with a fraction is the same
        // stored timestamp.
        assert_eq!(
            timestamp(datetime!(2026-12-20 12:11:12 +02:00)),
            "2026-12-20T10:11:12Z"
        );
        assert_eq!(
            timestamp(datetime!(2026-12-20 10:11:12.999 UTC)),
            "2026-12-20T10:11:12Z"
        );
        // Right now reads back whole, with nothing below the second.
        let written = now();
        assert_eq!(written.len(), 20, "{written}");
        let read = OffsetDateTime::parse(&written, &Rfc3339).expect("a timestamp reads back");
        assert_eq!(read.unix_timestamp_nanos() % 1_000_000_000, 0);
    }

    #[test]
    fn a_span_becomes_the_same_span_or_none() {
        assert_eq!(
            delta(std::time::Duration::from_secs(90)),
            SignedDuration::seconds(90)
        );
        assert_eq!(delta(std::time::Duration::ZERO), SignedDuration::ZERO);
        assert_eq!(delta(std::time::Duration::MAX), SignedDuration::ZERO);
    }

    #[test]
    fn invisible_characters_are_found_whatever_surrounds_them() {
        assert!(!has_invisible("Plain text, 123 — émoji 🦀", false));
        for text in [
            "a\tb",
            "a\x7Fb",
            "a\u{0085}b",
            "a\u{0001}b",
            "a\u{202A}b",
            "a\u{202E}b",
            "\u{2066}ab",
            "ab\u{2069}",
        ] {
            assert!(has_invisible(text, false), "{text:?}");
            assert!(has_invisible(text, true), "{text:?}");
        }
        // A plain direction mark is visible in its effect on adjacent text
        // only, and is left alone.
        assert!(!has_invisible("a\u{200F}b", false));

        // A line feed only where a text may run over several lines.
        assert!(!has_invisible("Two\nlines", true));
        assert!(has_invisible("Two\nlines", false));
        assert!(
            has_invisible("Two\r\nlines", true),
            "never a carriage return"
        );
        assert!(has_invisible("Tab\there", true));
        assert!(!has_invisible("", true));
    }

    #[test]
    fn split_list_handles_commas_newlines_and_blanks() {
        assert_eq!(
            split_list("a@example.com, b@example.com\n\n c@example.com ,"),
            ["a@example.com", "b@example.com", "c@example.com"]
        );
        assert!(split_list("  \n ").is_empty());
    }

    #[test]
    fn split_lines_keeps_commas_inside_items() {
        assert_eq!(
            split_lines("Rome, Italy\r\n\r\n Paris, France \n"),
            ["Rome, Italy", "Paris, France"]
        );
        assert!(split_lines("  \n ").is_empty());
    }

    #[test]
    fn base64_matches_rfc_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foob"), "Zm9vYg==");
        assert_eq!(base64(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn truncate_counts_characters_not_bytes() {
        assert_eq!(truncate("héllo wörld", 5), "héllo…");
        assert_eq!(truncate("short", 10), "short");
    }

    #[test]
    fn sanitize_filename_strips_paths_and_unsafe_characters() {
        assert_eq!(sanitize_filename("résumé final.pdf"), "r_sum__final.pdf");
        assert_eq!(sanitize_filename(r"C:\Users\me\photo.jpg"), "photo.jpg");
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("..."), "file");
        assert_eq!(sanitize_filename(""), "file");
        let long = format!("{}.pdf", "a".repeat(300));
        let cut = sanitize_filename(&long);
        assert!(cut.chars().count() <= 120);
        assert!(cut.ends_with(".pdf"));
    }

    #[test]
    fn escape_html_covers_markup_characters() {
        assert_eq!(
            escape_html(r#"<a href="x">&'</a>"#),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;"
        );
    }

    #[test]
    fn slugify_produces_file_safe_names() {
        assert_eq!(slugify("  Contact -- Us!  "), "contact-us");
        assert_eq!(slugify("Café München"), "caf-m-nchen");
        assert_eq!(slugify("///"), "");
    }

    #[test]
    fn email_check_rejects_obvious_junk() {
        assert!(looks_like_email("jane.doe@example.co.uk"));
        assert!(!looks_like_email("jane@localhost"));
        assert!(!looks_like_email("@example.com"));
        assert!(!looks_like_email("jane doe@example.com"));
    }

    #[test]
    fn human_size_picks_units() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(1536), "1.5 KB");
        assert_eq!(human_size(5 * 1024 * 1024), "5.0 MB");
    }
}
