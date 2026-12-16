use regex::Regex;
use std::sync::LazyLock;

static UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
        .expect("valid uuid regex")
});

static URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)[a-z][a-z0-9+.-]*://[^\s"'<>]+"#).expect("valid URL regex"));

static TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(token|secret|password|passwd|passphrase|api[_-]?key|auth(?:_?str|_?key)?|authorization|bearer|basic|private[_-]?key|public[_-]?key|pre[_-]?shared[_-]?key|peer[_-]?public[_-]?key|obfs[_-]?password|short[_-]?id|cookie)["']?[=:\s]+(?:(?:"[^"]*"|'[^']*')|["']?(?:(?:bearer|basic)\s+)?[^\s&,\x22']+)"#,
    )
    .expect("valid token regex")
});

static STANDALONE_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:\btskey-[A-Za-z0-9_-]{8,}\b|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b|\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b)",
    )
    .expect("valid standalone secret regex")
});

/// Redacts Bearer tokens, UUIDs, URLs, quoted secrets, JWTs, Tailscale auth keys,
/// and query token parameters from diagnostic logs using precompiled regexes.
pub fn redact_diagnostic_text(input: &str) -> String {
    let urls = URL_RE.replace_all(input, "[REDACTED-URL]");
    let step1 = UUID_RE.replace_all(&urls, "[REDACTED-UUID]");
    let step2 = TOKEN_RE.replace_all(&step1, "$1=[REDACTED]");
    STANDALONE_SECRET_RE
        .replace_all(&step2, "[REDACTED]")
        .into_owned()
}
