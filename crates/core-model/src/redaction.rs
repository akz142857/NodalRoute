use regex::Regex;
use std::sync::LazyLock;

static UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
        .expect("valid uuid regex")
});

static URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)[a-z][a-z0-9+.-]*://[^\s"'<>]+"#).expect("valid URL regex"));

static TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(token|secret|password|api[_-]?key|authorization|bearer|basic)["']?[=:\s]+["']?(?:(?:bearer|basic)\s+)?[^\s&,\x22']+"#)
        .expect("valid token regex")
});

/// Redacts Bearer tokens, UUIDs, and query token parameters from diagnostic logs using precompiled regexes.
pub fn redact_diagnostic_text(input: &str) -> String {
    let urls = URL_RE.replace_all(input, "[REDACTED-URL]");
    let step1 = UUID_RE.replace_all(&urls, "[REDACTED-UUID]");
    TOKEN_RE.replace_all(&step1, "$1=[REDACTED]").into_owned()
}
