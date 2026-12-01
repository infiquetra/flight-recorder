//! Shared credential redaction for recorded transport and application data.

pub use crate::event::{FlightRedactor, RedactedBlob, RedactedEvent};

use serde::Serialize;
use serde_json::Value;
use url::Url;

/// The marker for withheld data.
pub const REDACTED: &str = "[redacted]";
/// The prefix of a gateway ticket carried in a WebSocket subprotocol.
pub const TICKET_PREFIX: &str = "hermes-gateway-ticket.";

const URL_MARK: &str = "%5Bredacted%5D";
/// Maximum number of JSON strings decoded inside one another during redaction.
pub const MAX_EMBEDDED_JSON_DEPTH: usize = 8;
/// Maximum size of a string decoded as embedded JSON.
pub const MAX_EMBEDDED_JSON_BYTES: usize = 1_048_576;
const MAX_JSON_DEPTH: usize = 128;
const MAX_URL_CANDIDATES: usize = 64;

/// The only input data retained while a secret-entry field has focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MaskedInputRecord {
    kind: MaskedInputKind,
    pub len_after: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum MaskedInputKind {
    MaskedChar,
}

impl MaskedInputRecord {
    pub fn new(len_after: usize) -> Self {
        Self {
            kind: MaskedInputKind::MaskedChar,
            len_after,
        }
    }
}

/// The exact host spellings whose WebSocket paths can be retained.
pub fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "::1" | "[::1]") || host.eq_ignore_ascii_case("localhost")
}

/// Recognize credential names across case and separator conventions.
pub fn is_suspicious_key(key: &str) -> bool {
    const ENDINGS: &[&str] = &[
        "pass",
        "password",
        "passphrase",
        "credential",
        "credentials",
        "authorization",
        "apikey",
        "apikeys",
        "privatekey",
        "privatekeys",
        "publickey",
        "publickeys",
        "accesskey",
        "accesskeys",
        "signingkey",
        "signingkeys",
        "token",
        "ticket",
    ];
    let normalized: String = key
        .chars()
        .filter_map(|ch| match ch {
            'ſ' => Some('s'),
            'K' => Some('k'),
            ch if ch.is_ascii_alphanumeric() => Some(ch.to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    normalized.contains("secret") || ENDINGS.iter().any(|ending| normalized.ends_with(ending))
}

/// Hermes fields that may hold sensitive free text regardless of their position.
pub fn is_free_text_key(key: &str) -> bool {
    matches!(
        key,
        "system_prompt" | "credential_hint" | "launch_request" | "connect_url"
    )
}

/// Exact names withheld at any depth below a Hermes method's parameters.
pub fn method_denied_keys(method: &str) -> &'static [&'static str] {
    match method {
        "clarify.respond" | "clarify.lock" => &["answer"],
        "clarify" => &["answers"],
        "sudo.respond" | "vault.unlock" => &["password"],
        "secret.respond" | "mcp.servers.set_api_key" | "config.set" => &["value"],
        "terminal.read.respond" => &["text"],
        "model.save_key" | "session.resume" => &["api_key"],
        "mcp.servers.oauth.callback" => &["code", "state"],
        "connection.respond" => &["env"],
        "vault.add" => &["secret"],
        "mcp.servers.add" => &["config"],
        "plugins.manage" => &["values"],
        "diagnostics.share_nous" => &["extra_files"],
        "session.create" => &["api_key", "client_env"],
        "file.attach" => &["path", "data_url", "name"],
        "image.attach" | "image.detach" | "prompt.submit" | "prompt.replace_queued" => &["path"],
        "image.attach_bytes" => &["content_base64", "data", "filename", "ext"],
        "pdf.attach" => &["content_base64", "data", "filename", "path"],
        "request.answer" => &["result"],
        _ => &[],
    }
}

fn sensitive_header(name: &str) -> bool {
    let name = name.trim_ascii();
    [
        "cookie",
        "set-cookie",
        "set-cookie2",
        "authentication-info",
        "proxy-authentication-info",
        "sec-websocket-protocol",
        "sec-websocket-key",
    ]
    .iter()
    .any(|header| header.eq_ignore_ascii_case(name))
        || is_suspicious_key(name)
}

/// Keep header order and repeated names. Values without a text representation are withheld.
pub fn redact_http_headers<K, V>(headers: impl IntoIterator<Item = (K, V)>) -> Vec<(String, String)>
where
    K: AsRef<str>,
    V: AsRef<[u8]>,
{
    headers
        .into_iter()
        .map(|(name, value)| {
            let name = name.as_ref();
            let value = if sensitive_header(name) {
                REDACTED.to_owned()
            } else {
                std::str::from_utf8(value.as_ref())
                    .map_or_else(|_| REDACTED.to_owned(), redact_text)
            };
            (redact_text(name), value)
        })
        .collect()
}

/// Redact values recursively while retaining credential field names and ordinary data.
pub fn redact_json_value(value: &Value) -> Value {
    redact_value(value, &[], 0, 0)
}

fn redact_value(value: &Value, rules: &[&str], depth: usize, embedded: usize) -> Value {
    if depth >= MAX_JSON_DEPTH {
        return Value::String(REDACTED.to_owned());
    }
    match value {
        Value::Object(fields) => {
            let method = fields.get("method").and_then(Value::as_str);
            let mut params_rules = rules.to_vec();
            if let Some(method) = method {
                params_rules.extend(method_denied_keys(method));
            }
            Value::Object(
                fields
                    .iter()
                    .map(|(key, value)| {
                        let redacted_key = redact_unstructured(key);
                        let redacted_value = if redacted_key != *key
                            || rules.contains(&key.as_str())
                            || is_free_text_key(key)
                            || sensitive_header(key)
                        {
                            Value::String(REDACTED.to_owned())
                        } else {
                            let child_rules = if key == "params" {
                                &params_rules
                            } else {
                                rules
                            };
                            redact_value(value, child_rules, depth + 1, embedded)
                        };
                        (redacted_key, redacted_value)
                    })
                    .collect(),
            )
        }
        Value::Array(values) => Value::Array(
            values
                .iter()
                .map(|value| redact_value(value, rules, depth + 1, embedded))
                .collect(),
        ),
        Value::String(text) => Value::String(redact_text_at(text, rules, depth, embedded)),
        _ => value.clone(),
    }
}

/// Redact a text field, including credentials in embedded JSON or absolute URLs.
pub fn redact_text(raw: &str) -> String {
    redact_text_at(raw, &[], 0, 0)
}

fn redact_text_at(text: &str, rules: &[&str], depth: usize, embedded: usize) -> String {
    if looks_like_json(text) {
        if embedded >= MAX_EMBEDDED_JSON_DEPTH || text.len() > MAX_EMBEDDED_JSON_BYTES {
            return REDACTED.to_owned();
        }
        if let Ok(value) = serde_json::from_str::<Value>(text) {
            let redacted = redact_value(&value, rules, depth + 1, embedded + 1);
            return if redacted == value {
                text.to_owned()
            } else {
                redacted.to_string()
            };
        }
        // Malformed structured data cannot safely be walked by key.
        let trimmed = text.trim_start();
        if trimmed.starts_with('{')
            || trimmed
                .strip_prefix('[')
                .is_some_and(|tail| tail.trim_start().starts_with(['{', '[', '"']))
        {
            return REDACTED.to_owned();
        }
    }
    redact_unstructured(text)
}

fn looks_like_json(text: &str) -> bool {
    let trimmed = text.trim();
    let mut chars = trimmed.chars();
    match chars.next() {
        Some('{') => chars.as_str().trim_start().starts_with('"') || trimmed == "{}",
        Some('[') => true,
        Some('"') => trimmed.ends_with('"'),
        _ => false,
    }
}

/// Decode a bounded string that may contain a JSON object, array or another string.
pub fn parse_embedded_json(text: &str) -> Option<Value> {
    let trimmed = text.trim();
    if text.len() > MAX_EMBEDDED_JSON_BYTES || !trimmed.starts_with(['{', '[', '"']) {
        return None;
    }
    serde_json::from_str(trimmed).ok()
}

/// Recognize OAuth URLs that may be hidden behind an embedded JSON parsing limit.
pub fn may_hold_unparsed_url(text: &str) -> bool {
    text.trim_start().starts_with(['{', '[', '"'])
        && text.contains("://")
        && ["auth_url", "state=", "code="]
            .iter()
            .any(|needle| text.contains(needle))
}

fn redact_unstructured(text: &str) -> String {
    if let Some(clean) = clean_url(text) {
        return clean;
    }
    if looks_like_absolute_url(text)
        || token_shapes(text).next().is_some()
        || sensitive_assignment(text)
        || text_holds_url_secret(text, true)
    {
        REDACTED.to_owned()
    } else {
        text.to_owned()
    }
}

fn looks_like_absolute_url(text: &str) -> bool {
    text.trim_start()
        .split_once("://")
        .is_some_and(|(scheme, _)| {
            scheme.starts_with(|ch: char| ch.is_ascii_alphabetic())
                && scheme
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'))
        })
}

/// Edit the original spelling of an absolute URL. Withhold the whole value when its
/// authority cannot be separated or the edited URL still carries a recognizable secret.
pub fn clean_url(raw: &str) -> Option<String> {
    if !raw.contains(':') {
        return None;
    }
    let parsed = Url::parse(raw).ok()?;
    parsed.host()?;
    let Some(parts) = UrlParts::from_raw(raw, &parsed) else {
        return Some(REDACTED.to_owned());
    };
    let edited = parts.redacted(&parsed);
    if url_rewrite_still_live(&edited) {
        Some(REDACTED.to_owned())
    } else {
        Some(edited)
    }
}

/// Redact an endpoint, withholding malformed and relative URLs.
pub fn redact_url(raw: &str) -> String {
    clean_url(raw).unwrap_or_else(|| REDACTED.to_owned())
}

struct UrlParts<'a> {
    prefix: &'a str,
    authority: &'a str,
    path: &'a str,
    query: Option<&'a str>,
    fragment: Option<&'a str>,
}

impl<'a> UrlParts<'a> {
    fn from_raw(raw: &'a str, parsed: &Url) -> Option<Self> {
        let scheme_end = raw.find("://")?;
        if !raw[..scheme_end]
            .trim_start()
            .eq_ignore_ascii_case(parsed.scheme())
        {
            return None;
        }
        let (prefix, rest) = raw.split_at(scheme_end + 3);
        // Special URLs accept backslashes as path separators, so they must also end
        // the raw authority here.
        let authority_end = if matches!(
            parsed.scheme(),
            "http" | "https" | "ws" | "wss" | "ftp" | "file"
        ) {
            rest.find(['/', '\\', '?', '#'])
        } else {
            rest.find(['/', '?', '#'])
        };
        let (authority, tail) = rest.split_at(authority_end.unwrap_or(rest.len()));
        if authority.is_empty() {
            return None;
        }
        let (path_query, fragment) = split_optional(tail, '#');
        let (path, query) = split_optional(path_query, '?');
        Some(Self {
            prefix,
            authority,
            path,
            query,
            fragment,
        })
    }

    fn host_port(&self) -> &str {
        self.authority
            .rsplit_once('@')
            .map_or(self.authority, |(_, tail)| tail)
    }

    fn withhold_path(&self, url: &Url) -> bool {
        let host_port = self.host_port();
        let host = if host_port.starts_with('[') {
            host_port
                .find(']')
                .map_or(host_port, |end| &host_port[..=end])
        } else {
            host_port
                .split_once(':')
                .map_or(host_port, |(host, _)| host)
        };
        // URL parsing normalizes aliases such as 127.1. Only the written host can
        // establish the exception for the exact loopback spellings.
        matches!(url.scheme(), "ws" | "wss") && !is_loopback_host(host)
    }

    fn redacted(&self, url: &Url) -> String {
        let mut out = self.prefix.to_owned();
        if let Some((userinfo, _)) = self.authority.rsplit_once('@') {
            if !userinfo.is_empty() {
                out.push_str(URL_MARK);
            }
            out.push('@');
        }
        out.push_str(self.host_port());
        if self.withhold_path(url) && !self.path.is_empty() {
            out.push('/');
            out.push_str(URL_MARK);
        } else {
            out.push_str(self.path);
        }
        if let Some(query) = self.query {
            out.push('?');
            for (index, pair) in query.split('&').enumerate() {
                if index > 0 {
                    out.push('&');
                }
                if let Some((key, value)) = pair.split_once('=')
                    && !value.is_empty()
                    && credential_query_key(&form_query_name(key))
                {
                    out.push_str(key);
                    out.push('=');
                    out.push_str(URL_MARK);
                } else {
                    out.push_str(pair);
                }
            }
        }
        if let Some(fragment) = self.fragment {
            out.push('#');
            if !fragment.is_empty() {
                out.push_str(URL_MARK);
            }
        }
        out
    }
}

fn split_optional(text: &str, delimiter: char) -> (&str, Option<&str>) {
    text.split_once(delimiter)
        .map_or((text, None), |(before, after)| (before, Some(after)))
}

fn url_rewrite_still_live(edited: &str) -> bool {
    let Ok(parsed) = Url::parse(edited) else {
        return true;
    };
    if parsed.host().is_none()
        || text_holds_url_secret(edited, true)
        || token_shapes(edited).next().is_some()
        || sensitive_assignment(edited)
    {
        return true;
    }
    if edited.contains('%') {
        // The ordinary scan sees the written bytes. A percent-encoded token shape or
        // nested URL can also survive a rewrite in an otherwise unremarkable field.
        let decoded = percent_decode(edited);
        token_shapes(&decoded).next().is_some()
            || decoded.match_indices("://").count() > edited.match_indices("://").count()
                && text_holds_url_secret(&decoded, true)
    } else {
        false
    }
}

fn form_query_name(key: &str) -> String {
    let stripped = key.replace(['\t', '\n', '\r'], "").replace('+', " ");
    percent_decode(&stripped).to_lowercase()
}

fn credential_query_key(key: &str) -> bool {
    matches!(key, "token" | "ticket" | "internal" | "state" | "code") || is_suspicious_key(key)
}

fn percent_decode(text: &str) -> String {
    let mut decoded = Vec::with_capacity(text.len());
    let mut bytes = text.as_bytes().iter();
    while let Some(&byte) = bytes.next() {
        if byte == b'%'
            && let [a, b, ..] = bytes.as_slice()
            && let (Some(a), Some(b)) = (char::from(*a).to_digit(16), char::from(*b).to_digit(16))
        {
            decoded.push((a * 16 + b) as u8);
            bytes.next();
            bytes.next();
        } else {
            decoded.push(byte);
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

fn withheld_url_value(value: &str) -> bool {
    if value.is_empty() || value == REDACTED {
        return true;
    }
    let mut decoded = std::borrow::Cow::Borrowed(value);
    for _ in 0..3 {
        if !decoded.contains('%') {
            break;
        }
        decoded = std::borrow::Cow::Owned(percent_decode(&decoded));
        if decoded == REDACTED {
            return true;
        }
    }
    false
}

fn parsed_url_holds_live_secret(text: &str, parsed: &Url, require_withholding: bool) -> bool {
    if require_withholding {
        let Some(parts) = UrlParts::from_raw(text, parsed) else {
            // A browser normalized a URL whose original authority we cannot separate.
            return true;
        };
        if !withheld_url_value(parsed.username())
            || parsed
                .password()
                .is_some_and(|value| !withheld_url_value(value))
            || parts.withhold_path(parsed)
                && !parts.path.is_empty()
                && (parts.path == "/"
                    || !withheld_url_value(parts.path.strip_prefix('/').unwrap_or(parts.path)))
        {
            return true;
        }
    }
    pairs_hold_live_secret(parsed.query_pairs())
        || parsed.fragment().is_some_and(|fragment| {
            if require_withholding {
                !withheld_url_value(fragment)
            } else {
                fragment_holds_live_secret(fragment)
            }
        })
}

fn pairs_hold_live_secret<'a>(
    pairs: impl IntoIterator<Item = (std::borrow::Cow<'a, str>, std::borrow::Cow<'a, str>)>,
) -> bool {
    pairs.into_iter().any(|(key, value)| {
        credential_query_key(&key.replace(['\t', '\n', '\r'], "").to_lowercase())
            && !withheld_url_value(&value)
    })
}

fn fragment_holds_live_secret(fragment: &str) -> bool {
    let mut queries = std::iter::successors(Some(fragment), |rest| {
        rest.split_once('?').map(|(_, query)| query)
    });
    queries
        .by_ref()
        .take(17)
        .any(|query| pairs_hold_live_secret(url::form_urlencoded::parse(query.as_bytes())))
        || queries.next().is_some()
}

fn text_holds_url_secret(text: &str, require_withholding: bool) -> bool {
    if !text.contains(':') {
        return false;
    }
    if text.match_indices("://").nth(MAX_URL_CANDIDATES).is_some() {
        return true;
    }
    let is_live = |candidate: &str| {
        Url::parse(candidate).ok().is_some_and(|parsed| {
            parsed.has_host()
                && parsed_url_holds_live_secret(candidate, &parsed, require_withholding)
        })
    };
    if is_live(text) {
        return true;
    }
    let mut candidates = 0;
    for (colon, _) in text.match_indices(':') {
        let start = text[..colon]
            .char_indices()
            .rev()
            .take_while(|(_, ch)| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'))
            .last()
            .map_or(colon, |(start, _)| start);
        let scheme = &text[start..colon];
        if !text[colon..].starts_with("://") && !web_scheme(scheme) {
            continue;
        }
        candidates += 1;
        if candidates > MAX_URL_CANDIDATES || is_live(url_candidate(&text[start..])) {
            return true;
        }
    }
    false
}

fn web_scheme(scheme: &str) -> bool {
    ["http", "https", "ws", "wss"]
        .iter()
        .any(|name| scheme.eq_ignore_ascii_case(name))
}

fn url_candidate(tail: &str) -> &str {
    let end = tail
        .find(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '<' | '>' | '`'))
        .unwrap_or(tail.len());
    tail[..end].trim_end_matches(['.', ',', ')', ';'])
}

fn word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_word_start(bytes: &[u8], index: usize) -> bool {
    index == 0 || !word_byte(bytes[index - 1])
}

fn has_token(text: &str, prefix: &str, min: usize, accepts: fn(u8) -> bool) -> bool {
    text.match_indices(prefix).any(|(index, _)| {
        is_word_start(text.as_bytes(), index)
            && text[index + prefix.len()..]
                .bytes()
                .take(min)
                .filter(|byte| accepts(*byte))
                .count()
                == min
    })
}

fn bearer_token(text: &str) -> bool {
    text.as_bytes().windows(6).enumerate().any(|(index, word)| {
        if !word.eq_ignore_ascii_case(b"bearer") || !is_word_start(text.as_bytes(), index) {
            return false;
        }
        let tail = &text[index + word.len()..];
        let token = tail.trim_start_matches(char::is_whitespace);
        tail.len() != token.len()
            && token
                .bytes()
                .take(16)
                .filter(|byte| byte.is_ascii_alphanumeric() || b"._~+/=-".contains(byte))
                .count()
                == 16
    })
}

fn aws_access_key(text: &str) -> bool {
    text.match_indices("AKIA").any(|(index, _)| {
        let tail = &text.as_bytes()[index + 4..];
        is_word_start(text.as_bytes(), index)
            && tail.get(..16).is_some_and(|token| {
                token
                    .iter()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
            })
            && tail.get(16).is_none_or(|byte| !word_byte(*byte))
    })
}

fn jwt(text: &str) -> bool {
    text.match_indices("eyJ").any(|(index, _)| {
        is_word_start(text.as_bytes(), index)
            && text[index + 3..]
                .split('.')
                .take(3)
                .enumerate()
                .filter(|(part, segment)| {
                    let valid = |byte| word_byte(byte) || byte == b'-';
                    if *part == 2 {
                        segment.bytes().take(10).filter(|byte| valid(*byte)).count() == 10
                    } else {
                        segment.len() >= 10 && segment.bytes().all(valid)
                    }
                })
                .count()
                == 3
    })
}

fn private_key(text: &str) -> bool {
    text.match_indices("-----BEGIN ").any(|(index, prefix)| {
        let tail = &text[index + prefix.len()..];
        let end = tail
            .bytes()
            .take_while(|byte| byte.is_ascii_uppercase() || *byte == b' ')
            .count();
        tail[..end].ends_with("PRIVATE KEY") && tail[end..].starts_with("-----")
    })
}

fn token_shapes(text: &str) -> impl Iterator<Item = &'static str> {
    [
        ("ticket-subprotocol", text.contains(TICKET_PREFIX)),
        ("bearer", bearer_token(text)),
        (
            "sk-key",
            has_token(text, "sk-", 20, |b| word_byte(b) || b == b'-'),
        ),
        (
            "github-token",
            ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]
                .iter()
                .any(|prefix| has_token(text, prefix, 30, |b| b.is_ascii_alphanumeric()))
                || text.match_indices("github_pat_").any(|(index, prefix)| {
                    text[index + prefix.len()..]
                        .bytes()
                        .take(20)
                        .filter(|byte| word_byte(*byte))
                        .count()
                        == 20
                }),
        ),
        ("aws-access-key", aws_access_key(text)),
        (
            "slack-token",
            ["xoxa-", "xoxb-", "xoxp-", "xoxr-", "xoxs-"]
                .iter()
                .any(|prefix| {
                    has_token(text, prefix, 10, |b| b.is_ascii_alphanumeric() || b == b'-')
                }),
        ),
        ("jwt", jwt(text)),
        ("private-key", private_key(text)),
    ]
    .into_iter()
    .filter_map(|(name, matched)| matched.then_some(name))
}

fn sensitive_assignment(text: &str) -> bool {
    text.match_indices([':', '=']).any(|(delimiter, _)| {
        let prefix = text[..delimiter]
            .trim_end_matches([' ', '\t'])
            .trim_end_matches(['"', '\'']);
        let key_start = prefix
            .rfind(|ch: char| !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-')))
            .map_or(0, |pos| {
                pos + prefix[pos..].chars().next().map_or(0, char::len_utf8)
            });
        if prefix[..key_start].ends_with(['/', '?', '&', '#']) && prefix.contains("://") {
            // Absolute URL components are checked by the URL parser.
            return false;
        }
        let value = text[delimiter + 1..]
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .trim_matches(['"', '\'', ',', '}']);
        !withheld_url_value(value) && sensitive_header(&prefix[key_start..])
    })
}

/// A finding identifies its rule and line without storing the matching bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanHit {
    pub line: usize,
    pub rule: &'static str,
}

/// Find secret-shaped text, including credentials in decoded JSON and absolute URLs.
/// The scan also accepts existing frame logs with ordinary WebSocket paths.
pub fn scan_for_secrets(text: &str) -> Vec<ScanHit> {
    let mut hits = Vec::new();
    for (line, content) in text.lines().enumerate() {
        let mut rules = Vec::new();
        // Scan decoded strings so JSON escape characters cannot be mistaken for URL bytes.
        if let Some(value) = parse_embedded_json(content) {
            scan_value(&value, &mut rules, 0);
        } else {
            scan_text(content, &mut rules);
        }
        hits.extend(rules.into_iter().map(|rule| ScanHit {
            line: line + 1,
            rule,
        }));
    }
    hits
}

fn add_rule(rules: &mut Vec<&'static str>, rule: &'static str) {
    if !rules.contains(&rule) {
        rules.push(rule);
    }
}

fn scan_text(text: &str, rules: &mut Vec<&'static str>) {
    for rule in token_shapes(text) {
        add_rule(rules, rule);
    }
    let mut candidates = text.match_indices("://");
    // Candidate parsing can read to the end of the input for every separator.
    if candidates.clone().nth(MAX_URL_CANDIDATES).is_some() {
        add_rule(rules, "url-secret-query");
        return;
    }
    if candidates.any(|(index, _)| {
        url_candidate(&text[index + 3..])
            .split(['/', '\\', '?', '#'])
            .next()
            .and_then(|authority| authority.rsplit_once('@'))
            .is_some_and(|(userinfo, _)| !withheld_url_value(userinfo))
    }) {
        add_rule(rules, "url-userinfo");
    }
    if text_holds_url_secret(text, false) {
        add_rule(rules, "url-secret-query");
    }
}

fn scan_value(value: &Value, rules: &mut Vec<&'static str>, depth: usize) {
    match value {
        Value::Object(fields) => {
            for (key, child) in fields {
                if sensitive_header(key)
                    && child
                        .as_str()
                        .is_some_and(|text| !text.is_empty() && text != REDACTED)
                {
                    add_rule(rules, "unredacted-suspicious-key");
                }
                scan_text(key, rules);
                scan_value(child, rules, depth);
            }
        }
        Value::Array(values) => {
            for value in values {
                scan_value(value, rules, depth);
            }
        }
        Value::String(text) => {
            if depth < MAX_EMBEDDED_JSON_DEPTH
                && let Some(value) = parse_embedded_json(text)
            {
                scan_value(&value, rules, depth + 1);
            } else {
                scan_text(text, rules);
                if (depth >= MAX_EMBEDDED_JSON_DEPTH || text.len() > MAX_EMBEDDED_JSON_BYTES)
                    && may_hold_unparsed_url(text)
                {
                    add_rule(rules, "url-secret-query");
                }
            }
        }
        _ => {}
    }
}

/// Find literal matches without returning their values.
pub fn scan_literals(text: &str, forbidden: &[String]) -> Vec<ScanHit> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| {
            forbidden
                .iter()
                .any(|literal| !literal.is_empty() && line.contains(literal))
        })
        .map(|(line, _)| ScanHit {
            line: line + 1,
            rule: "forbidden-literal",
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn only_the_named_loopback_addresses_and_localhost_keep_websocket_paths() {
        for host in ["localhost", "LOCALHOST", "127.0.0.1", "::1", "[::1]"] {
            assert!(is_loopback_host(host), "{host}");
        }
        for host in [
            "127.0.0.2",
            "127.1",
            "localhost.",
            "0x7f000001",
            "example.invalid",
        ] {
            assert!(!is_loopback_host(host), "{host}");
        }
        for host in ["127.0.0.1:9222", "LOCALHOST", "[::1]"] {
            let url = format!("ws://{host}/devtools/browser/local-id");
            assert_eq!(redact_url(&url), url);
        }
        for host in [
            "127.0.0.2",
            "127.1",
            "localhost.",
            "0x7f000001",
            "example.invalid",
        ] {
            let url = format!("WsS://{host}/private");
            assert_eq!(redact_url(&url), format!("WsS://{host}/%5Bredacted%5D"));
        }
        for url in [
            "wss://example.invalid",
            "wss://localhost/",
            "https://example.invalid/",
            "https://Host/a%2Fb",
        ] {
            assert_eq!(redact_url(url), url);
        }
    }

    #[test]
    fn remote_websocket_root_path_is_withheld_even_before_a_query() {
        for scheme in ["ws", "wss"] {
            for query in ["", "?keep=1"] {
                let raw = format!("{scheme}://example.invalid/{query}");
                let expected = format!("{scheme}://example.invalid/%5Bredacted%5D{query}");
                assert_eq!(redact_url(&raw), expected);
                assert_eq!(redact_url(&expected), expected);
            }
        }
    }

    #[test]
    fn url_preserves_spelling_and_masks_each_credential_position() {
        let raw = "wss://synthetic:name@Host/a%2Fb?Api%5FKey=hidden&mode=ok#anything";
        let expected = "wss://%5Bredacted%5D@Host/%5Bredacted%5D?Api%5FKey=%5Bredacted%5D&mode=ok#%5Bredacted%5D";
        assert_eq!(redact_url(raw), expected);
        assert_eq!(redact_url(expected), expected);

        let unusual = "https://Host/a%2Fb?st%09ate=hidden&co\tde=hidden&keep=1";
        assert_eq!(redact_url(unusual), REDACTED);
        assert_eq!(redact_url("wss:////host/private"), REDACTED);
        assert_eq!(redact_url("wss:/host/private"), REDACTED);
        assert_eq!(redact_url("not a URL"), REDACTED);
    }

    #[test]
    fn structured_redaction_keeps_shape_and_applies_hermes_method_rules() {
        let raw = json!({
            "method": "secret.respond",
            "params": {
                "value": "arbitrary credential",
                "input_tokens": 3,
                "headers": {"Set-Cookie": ["opaque credential"]},
                "embedded": r#"{"apiKey":"arbitrary credential","ok":true}"#,
            },
        });
        assert_eq!(
            redact_json_value(&raw),
            json!({
                "method": "secret.respond",
                "params": {
                    "value": REDACTED,
                    "input_tokens": 3,
                    "headers": {"Set-Cookie": REDACTED},
                    "embedded": r#"{"apiKey":"[redacted]","ok":true}"#,
                },
            })
        );
    }

    #[test]
    fn text_withholds_secret_shapes_outside_structured_fields() {
        for text in [
            "upgrade hermes-gateway-ticket.synthetic",
            "failed with Bearer synthetic-authorization",
            "Authorization: Basic c3ludGhldGlj",
            "Cookie: session=opaque",
            r#"gateway response: {"apiKey":"opaque"}"#,
            "could not connect to wss://example.invalid/private",
            "could not connect to wss:/example.invalid/private",
            "example\n-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic",
        ] {
            assert_eq!(redact_text(text), REDACTED, "{text}");
        }
        assert_eq!(
            redact_text("rendered a normal response"),
            "rendered a normal response"
        );
    }

    #[test]
    fn header_redaction_handles_repeated_names_variables_and_invalid_text() {
        assert_eq!(
            redact_http_headers([
                ("Authorization", b"opaque".as_slice()),
                ("Set-Cookie", b"session=opaque"),
                ("set-cookie", b"another=opaque"),
                ("X-Api-Key", b"arbitrary"),
                (
                    "Location",
                    b"https://example.invalid/authorize?state=opaque"
                ),
                ("x-unknown", b"\xff"),
                ("Content-Type", b"text/plain"),
            ]),
            [
                ("Authorization", REDACTED),
                ("Set-Cookie", REDACTED),
                ("set-cookie", REDACTED),
                ("X-Api-Key", REDACTED),
                (
                    "Location",
                    "https://example.invalid/authorize?state=%5Bredacted%5D"
                ),
                ("x-unknown", REDACTED),
                ("Content-Type", "text/plain"),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
        );
    }

    #[test]
    fn masked_input_serializes_only_the_kind_and_length() {
        assert_eq!(
            serde_json::to_value(MaskedInputRecord::new(24)).unwrap(),
            json!({"kind": "masked_char", "len_after": 24})
        );
    }

    #[test]
    fn the_scan_reports_shapes_and_line_numbers_without_matched_text() {
        let samples = [
            ("sk-key", format!("sk-{}", "c".repeat(20))),
            ("github-token", format!("ghp_{}", "c".repeat(30))),
            ("github-token", format!("github_pat_{}", "c".repeat(20))),
            ("slack-token", format!("xoxb-{}", "c".repeat(10))),
            (
                "aws-access-key",
                format!("{}{}", ["AK", "IA"].concat(), "C".repeat(16)),
            ),
            ("jwt", format!("eyJ{0}.{0}.{0}", "c".repeat(11))),
            (
                "url-userinfo",
                "https://synthetic:opaque@example.invalid".into(),
            ),
            (
                "url-secret-query",
                "https://example.invalid/?st%61te=opaque".into(),
            ),
            (
                "url-secret-query",
                "https://example.invalid/#/go?code=opaque".into(),
            ),
            (
                "unredacted-suspicious-key",
                r#"{"embedded":"{\"password\":\"opaque\"}"}"#.into(),
            ),
        ];
        let text = samples
            .iter()
            .map(|(_, text)| text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let hits = scan_for_secrets(&text);
        for (index, (rule, sample)) in samples.iter().enumerate() {
            assert!(hits.contains(&ScanHit {
                line: index + 1,
                rule
            }));
            assert!(!format!("{hits:?}").contains(sample));
        }
        assert_eq!(
            scan_literals("clean\r\nopaque\n", &["opaque".into(), String::new()]),
            vec![ScanHit {
                line: 2,
                rule: "forbidden-literal"
            }]
        );
    }

    #[test]
    fn undecodable_structured_data_and_candidates_that_exceed_limits_are_withheld() {
        for text in [
            r#"{"password":"opaque""#,
            r#"[{"password":"opaque"}"#,
            "wss://[invalid-host]/opaque",
            "https://example.invalid/a%2Fb?redirect=https%3A%2F%2Fexample.invalid%2F%3Ftoken%3Dopaque",
        ] {
            assert_eq!(redact_text(text), REDACTED);
        }
        let encoded_websocket = r#"[0,"wss:\/\/example.invalid\/opaque"]"#;
        assert_eq!(
            redact_text(encoded_websocket),
            r#"[0,"wss://example.invalid/%5Bredacted%5D"]"#
        );
        let oversized = format!("{{\"value\":\"{}\"}}", "c".repeat(MAX_EMBEDDED_JSON_BYTES));
        assert_eq!(redact_text(&oversized), REDACTED);
        assert_eq!(
            redact_text(&"a:// ".repeat(MAX_URL_CANDIDATES + 1)),
            REDACTED
        );
    }

    #[test]
    fn scans_nested_oauth_urls_after_decoding_json_escapes() {
        let nested_url = |code| {
            json!({"payload": json!({
                "auth_url": format!("https://example.invalid/authorize?state={URL_MARK}&code={code}")
            }).to_string()})
            .to_string()
        };
        assert!(scan_for_secrets(&nested_url(URL_MARK)).is_empty());
        assert_eq!(
            scan_for_secrets(&nested_url("opaque")),
            vec![ScanHit {
                line: 1,
                rule: "url-secret-query"
            }]
        );
    }

    proptest! {
        #[test]
        fn credential_positions_never_return_the_generated_value(value in "[a-z]{24}") {
            let url = format!("wss://{value}@example.invalid/{value}?state={value}#{value}");
            let raw = json!({"url": url, "authorization": value, "count": 1});
            let edited = redact_json_value(&raw);
            prop_assert!(!edited.to_string().contains(&value));
            prop_assert!(scan_for_secrets(&edited.to_string()).is_empty());
            prop_assert_eq!(edited, redact_json_value(&redact_json_value(&raw)));
        }
    }
}
