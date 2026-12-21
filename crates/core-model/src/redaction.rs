use regex::Regex;
use std::borrow::Cow;
use std::sync::LazyLock;

static UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
        .expect("valid uuid regex")
});

static URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)[a-z][a-z0-9+.-]*://[^\s"'<>]+"#).expect("valid URL regex"));

static TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(token|secret|password|passwd|passphrase|api[_-]?key|auth(?:_?str|_?key)?|authorization|bearer|basic|private[_-]?key|public[_-]?key|pre[_-]?shared[_-]?key|peer[_-]?public[_-]?key|obfs[_-]?password|short[_-]?id|cookie)(?:\\?"|')?[=:\s]+(?:(?:"[^"]*"|\\?"(?:\\.|[^"\\])*\\?"|'[^']*')|["']?(?:(?:bearer|basic)\s+)?[^\s&,\x22']+)"#,
    )
    .expect("valid token regex")
});

static STANDALONE_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:\btskey-[A-Za-z0-9_-]{8,}\b|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b|\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b)",
    )
    .expect("valid standalone secret regex")
});

#[inline]
fn maybe_has_uuid(s: &str) -> bool {
    // A UUID is 36 bytes containing at least 4 hyphens.
    s.len() >= 36 && s.as_bytes().iter().filter(|&&b| b == b'-').count() >= 4
}

#[inline]
fn maybe_has_standalone_secret(s: &str) -> bool {
    s.contains("tskey-")
        || s.contains("eyJ")
        || s.contains("sk-")
        || s.contains("ghp_")
        || s.contains("github_pat_")
}

#[inline]
fn maybe_has_token_keyword(s: &str) -> bool {
    if !s.bytes().any(|b| matches!(b, b'=' | b':' | b' ' | b'\t')) {
        return false;
    }
    // Cheap ASCII case-insensitive scan for any trigger byte pair of TOKEN_RE prefixes:
    // to(ken), se(cret), pa(ss...), ap(i_key), au(th...), be(arer), ba(sic),
    // pr(ivate/pre_shared), pu(blic), pe(er), ob(fs), sh(ort_id), co(okie).
    let bytes = s.as_bytes();
    bytes.windows(3).any(|w| {
        let a = w[0].to_ascii_lowercase();
        let b = w[1].to_ascii_lowercase();
        let c = w[2].to_ascii_lowercase();
        matches!(
            (a, b, c),
            (b't', b'o', b'k')
                | (b's', b'e', b'c')
                | (b'p', b'a', b's')
                | (b'a', b'p', b'i')
                | (b'a', b'u', b't')
                | (b'b', b'e', b'a')
                | (b'b', b'a', b's')
                | (b'p', b'r', b'i')
                | (b'p', b'r', b'e')
                | (b'p', b'u', b'b')
                | (b'p', b'e', b'e')
                | (b'o', b'b', b'f')
                | (b's', b'h', b'o')
                | (b'c', b'o', b'o')
        )
    })
}

/// Redacts Bearer tokens, UUIDs, URLs, quoted secrets, JWTs, Tailscale auth keys,
/// and query token parameters from diagnostic logs using precompiled regexes with
/// zero-allocation fast-path pre-guards for ordinary log lines.
pub fn redact_diagnostic_text(input: &str) -> String {
    let mut cur: Cow<'_, str> = Cow::Borrowed(input);
    if cur.contains("://")
        && let Cow::Owned(next) = URL_RE.replace_all(&cur, "[REDACTED-URL]")
    {
        cur = Cow::Owned(next);
    }
    if maybe_has_uuid(&cur)
        && let Cow::Owned(next) = UUID_RE.replace_all(&cur, "[REDACTED-UUID]")
    {
        cur = Cow::Owned(next);
    }
    if maybe_has_token_keyword(&cur)
        && let Cow::Owned(next) = TOKEN_RE.replace_all(&cur, "$1=[REDACTED]")
    {
        cur = Cow::Owned(next);
    }
    if maybe_has_standalone_secret(&cur)
        && let Cow::Owned(next) = STANDALONE_SECRET_RE.replace_all(&cur, "[REDACTED]")
    {
        cur = Cow::Owned(next);
    }
    cur.into_owned()
}
