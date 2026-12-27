//! Regular expressions that admins write for fields with custom validation.
//!
//! A pattern has to match the whole answer, exactly as browsers treat the
//! `pattern` attribute, so that the two agree wherever both apply. Patterns
//! are compiled with the `regex` crate, which matches in linear time: no
//! answer, however crafted, can keep the server busy.
//!
//! What a pattern costs to *compile* is another matter: nested repetitions
//! turn a dozen characters into megabytes. So a pattern is compiled within a
//! size limit before it is stored, and once more at most afterwards: the
//! compiled form is kept in a [`Cache`] from one submission to the next.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use regex::{Regex, RegexBuilder};

/// Longest accepted pattern.
pub const MAX_PATTERN_CHARS: usize = 200;

/// Most memory a compiled pattern may take. Anything a validation rule could
/// sensibly need fits in a few kilobytes; this leaves room for extravagance
/// and still stops a short pattern from expanding without bound.
const SIZE_LIMIT: usize = 1024 * 1024;

/// Most patterns kept compiled at once. A site has a handful of forms with a
/// pattern field or two each; past this the cache starts over rather than grow.
const MAX_CACHED: usize = 256;

/// Patterns, kept compiled from one submission to the next.
#[derive(Debug, Default)]
pub struct Cache {
    compiled: Mutex<HashMap<String, Option<Arc<Regex>>>>,
}

impl Cache {
    pub fn new() -> Self {
        Self::default()
    }

    /// The compiled `pattern`, compiled now if it is not kept yet.
    ///
    /// `None` when the pattern does not compile, and that is kept too: a
    /// stored pattern that cannot be used then costs no more than its first
    /// attempt, rather than a failing compile on every submission.
    pub fn get(&self, pattern: &str) -> Option<Arc<Regex>> {
        let mut compiled = self.lock();
        if !compiled.contains_key(pattern) && compiled.len() >= MAX_CACHED {
            compiled.clear();
        }
        compiled
            .entry(pattern.to_owned())
            .or_insert_with(|| compile(pattern).ok().map(Arc::new))
            .clone()
    }

    /// Forgets every pattern. Called when a form is saved, since its patterns
    /// may have changed; a stale one is harmless, only in the way.
    pub fn clear(&self) {
        self.lock().clear();
    }

    /// How many patterns are kept.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether no pattern is kept.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Option<Arc<Regex>>>> {
        // A poisoned lock only means another thread panicked mid-request; the
        // map is still structurally sound, so keep using it rather than failing.
        self.compiled.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The pattern in the form that is compiled.
fn anchored(pattern: &str) -> String {
    format!("^(?:{pattern})$")
}

/// Compiles `pattern` as the app uses it, within the size limit.
fn compile(pattern: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(&anchored(pattern))
        .size_limit(SIZE_LIMIT)
        .build()
}

/// Checks a pattern an admin typed, before it is stored.
pub fn check(pattern: &str) -> Result<(), String> {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return Err("custom validation needs a regular expression.".to_owned());
    }
    if pattern.chars().count() > MAX_PATTERN_CHARS {
        return Err(format!(
            "the regular expression must be {MAX_PATTERN_CHARS} characters or fewer."
        ));
    }
    match compile(pattern) {
        Ok(_) => Ok(()),
        Err(regex::Error::CompiledTooBig(_)) => {
            Err("the regular expression is too complex to compile.".to_owned())
        }
        Err(regex::Error::Syntax(message)) => Err(format!(
            "\"{pattern}\" is not a regular expression this app can use: {}",
            reason(&message)
        )),
        Err(_) => Err(format!(
            "\"{pattern}\" is not a regular expression this app can use."
        )),
    }
}

/// Whether `value` matches `pattern` in full, with the pattern taken compiled
/// from `cache` when it was seen before.
///
/// `None` when the stored pattern does not compile. Such a field is then
/// accepted unchecked: refusing every answer would lock visitors out.
pub fn matches(cache: &Cache, pattern: &str, value: &str) -> Option<bool> {
    cache.get(pattern).map(|regex| regex.is_match(value))
}

/// The engine's explanation ends with the line that names the problem.
fn reason(message: &str) -> &str {
    const MARKER: &str = "error: ";
    message
        .rfind(MARKER)
        .map_or(message.trim(), |at| message[at + MARKER.len()..].trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_must_match_the_whole_answer() {
        let cache = Cache::new();
        assert_eq!(matches(&cache, r"\d{4}", "1234"), Some(true));
        assert_eq!(matches(&cache, r"\d{4}", "a1234b"), Some(false));
        assert_eq!(matches(&cache, r"ab?", "a"), Some(true));
        assert_eq!(matches(&cache, r"ab?", ""), Some(false));

        // Anchors typed by the admin are harmless.
        assert_eq!(matches(&cache, r"^\d{4}$", "1234"), Some(true));
        assert_eq!(matches(&cache, r"^\d{4}$", "12345"), Some(false));
    }

    #[test]
    fn a_pattern_that_does_not_compile_matches_nothing_and_everything() {
        let cache = Cache::new();
        assert_eq!(matches(&cache, r"(a", "anything"), None);
        assert_eq!(cache.len(), 1, "the failure is kept too");
        assert_eq!(matches(&cache, r"(a", "anything else"), None);
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn a_pattern_is_compiled_once_and_kept_until_the_forms_change() {
        let cache = Cache::new();
        let first = cache.get(r"\d{4}").expect("it compiles");
        let again = cache.get(r"\d{4}").expect("it still compiles");
        assert!(
            Arc::ptr_eq(&first, &again),
            "the same compiled pattern, not a fresh one"
        );
        assert!(
            cache
                .get(r"\d{4}x")
                .is_some_and(|other| !Arc::ptr_eq(&first, &other))
        );
        assert_eq!(cache.len(), 2);

        cache.clear();
        assert_eq!(cache.len(), 0);
        let after = cache.get(r"\d{4}").expect("it compiles again");
        assert!(!Arc::ptr_eq(&first, &after), "compiled afresh after a save");
    }

    #[test]
    fn the_cache_does_not_grow_without_bound() {
        let cache = Cache::new();
        for index in 0..MAX_CACHED {
            assert!(cache.get(&format!("a{{{index}}}")).is_some());
        }
        assert_eq!(cache.len(), MAX_CACHED);
        let last = cache
            .get(&format!("a{{{}}}", MAX_CACHED - 1))
            .expect("still kept");

        // One more is over the limit: the cache starts over rather than grow.
        assert!(cache.get("b+").is_some());
        assert_eq!(cache.len(), 1);
        assert!(cache.get("b+").is_some());
        let kept = cache.get(&format!("a{{{}}}", MAX_CACHED - 1));
        assert!(
            kept.is_none_or(|again| !Arc::ptr_eq(&last, &again)),
            "what was there before is compiled afresh"
        );
    }

    #[test]
    fn usable_patterns_are_accepted_and_others_explained() {
        assert!(check(r"[A-Z]{2}-\d{4}").is_ok());
        assert!(check(r"^[a-z]+$").is_ok());

        let empty = check("  ").expect_err("needs a pattern");
        assert!(empty.contains("needs a regular expression"), "{empty}");

        let long = check(&"a".repeat(MAX_PATTERN_CHARS + 1)).expect_err("too long");
        assert!(long.contains("characters or fewer"), "{long}");

        // Look-ahead is not supported by the engine.
        let look_around = check(r"(?=a)b").expect_err("look-ahead");
        assert!(
            look_around.contains("not a regular expression this app can use"),
            "{look_around}"
        );
        assert!(!look_around.contains('\n'), "one line: {look_around}");

        let complex = check(&format!("({}){{1000}}{{1000}}", "a".repeat(50)));
        assert!(complex.is_err(), "bounded repetitions can explode in size");

        // Thirteen characters that the engine would take by default, as more
        // than a mebibyte of program: over this app's limit, and said so.
        let extravagant = check("(a{100}){500}").expect_err("too much program");
        assert!(
            extravagant.contains("too complex to compile"),
            "{extravagant}"
        );
        assert!(
            Regex::new("^(?:(a{100}){500})$").is_ok(),
            "under the engine's own limit"
        );
        // One step smaller fits.
        assert!(check("(a{100}){200}").is_ok());
    }
}
