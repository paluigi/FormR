//! Small helpers shared across modules.

use std::borrow::Cow;

/// Splits a comma- or newline-separated list into trimmed, non-empty items.
pub fn split_list(input: &str) -> Vec<String> {
    input
        .split([',', '\n', '\r'])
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

/// Current time as a fixed-width UTC timestamp, e.g. `2026-12-20T10:11:12Z`.
pub fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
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

    #[test]
    fn split_list_handles_commas_newlines_and_blanks() {
        assert_eq!(
            split_list("a@example.com, b@example.com\n\n c@example.com ,"),
            ["a@example.com", "b@example.com", "c@example.com"]
        );
        assert!(split_list("  \n ").is_empty());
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
