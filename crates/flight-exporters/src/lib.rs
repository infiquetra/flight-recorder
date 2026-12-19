//! Optional, preflight-checked export of persisted recordings.
//! Supply all known recording secrets in each configuration's `recording_secrets`
//! list. Original literals that were withheld at capture cannot be recovered
//! from the bundle. The destination credential is always checked separately.

use std::fmt;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExportPrivacy {
    #[default]
    Structural,
    /// Include re-redacted event content. Attachments and local paths stay private.
    RedactedFull,
}

#[derive(Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ExportError {
    #[error("invalid export destination [redacted]")]
    InvalidConfig,
    #[error("invalid recording [redacted]")]
    InvalidRecording,
    #[error("export privacy check failed [redacted]")]
    RedactionViolation,
    #[error("transport failed [redacted]")]
    Transport,
    #[error("destination rejected export [redacted]")]
    Rejected,
    #[error("destination partially rejected export [redacted]")]
    PartialRejection,
}

impl fmt::Debug for ExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(any(
    feature = "export-otlp",
    feature = "export-sentry",
    feature = "export-posthog"
))]
macro_rules! masked_config {
    () => {
        impl std::fmt::Display for Config {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("Config [redacted]")
            }
        }
        impl std::fmt::Debug for Config {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                std::fmt::Display::fmt(self, f)
            }
        }
    };
}

#[cfg(feature = "export-otlp")]
pub mod otlp;
#[cfg(feature = "export-posthog")]
pub mod posthog;
#[cfg(feature = "export-sentry")]
pub mod sentry;

#[cfg(any(
    feature = "export-otlp",
    feature = "export-sentry",
    feature = "export-posthog"
))]
mod transport {
    use super::{ExportError, ExportPrivacy};
    use ExportError::{InvalidConfig, InvalidRecording, RedactionViolation, Rejected};
    use flight_recorder::{ScrubAllowlist, query::Recording, redact, scrub};
    use serde_json::{Value, json};
    use std::{collections::BTreeMap, sync::Arc, time::Duration};
    use ureq::{
        Agent,
        config::AutoHeaderValue,
        http::Request,
        tls::{RootCerts, TlsConfig, TlsProvider},
    };
    use url::{Position, Url};

    pub(super) const LIMIT: usize = redact::MAX_EMBEDDED_JSON_BYTES;

    fn client(roots: RootCerts, https_only: bool) -> Agent {
        let provider = rustls_pq_rustcrypto::provider_with(Default::default());
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(roots)
            .unversioned_rustls_crypto_provider(Arc::new(provider))
            .build();
        Agent::config_builder()
            .tls_config(tls)
            .https_only(https_only)
            .proxy(None)
            .max_redirects(0)
            .user_agent(AutoHeaderValue::None)
            .accept(AutoHeaderValue::None)
            .accept_encoding(AutoHeaderValue::None)
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .new_agent()
    }

    fn omit_local_data(value: &mut Value) {
        match value {
            Value::Array(items) => items.iter_mut().for_each(omit_local_data),
            Value::Object(fields) => {
                fields.retain(|key, _| {
                    let key = key.to_ascii_lowercase();
                    !key.contains(['/', '\\'])
                        && !key.contains("path")
                        && !matches!(
                            key.as_str(),
                            "dir"
                                | "file"
                                | "directory"
                                | "location"
                                | "backtrace"
                                | "request_id"
                                | "blob_refs"
                                | "snapshot"
                                | "cast"
                        )
                });
                fields.values_mut().for_each(omit_local_data);
            }
            Value::String(s) if s.contains(['/', '\\']) => *s = redact::REDACTED.into(),
            _ => {}
        }
    }

    /// All formats share the archive's event-name policy and request correlation.
    pub(super) fn project(
        recording: &Recording,
        privacy: ExportPrivacy,
        list: &ScrubAllowlist,
    ) -> Result<Vec<Value>, ExportError> {
        let mut projection = scrub::scrub_recording(recording, list);
        let manifest = &projection["manifest"];
        let id = manifest["flight_id"].as_str().ok_or(InvalidRecording)?;
        if id.bytes().all(|b| b == b'0') || manifest["schema_version"] != 1 {
            return Err(InvalidRecording);
        }
        let Value::Array(mut rows) = projection["events"].take() else {
            return Err(InvalidRecording);
        };
        let mut prev = 0;
        for (row, source) in rows.iter_mut().zip(&recording.events) {
            if source.seq <= prev {
                return Err(InvalidRecording);
            }
            prev = source.seq;
            row["flight_id"] = projection["manifest"]["flight_id"].clone();
            row["pin_reasons"] = projection["manifest"]["pin_reasons"].clone();
            row["flight.truncated_tail"] = projection["truncated_tail"].clone();
            if privacy == ExportPrivacy::RedactedFull {
                let mut content = redact::redact_json_value(&json!({
                    "attrs":source.attrs, "effects":source.effects,
                    "notices":source.notices, "errors":source.errors,
                }));
                omit_local_data(&mut content);
                row["content"] = content;
            }
        }
        Ok(rows)
    }

    /// Batch only at complete record boundaries. The encoder emits a fixed
    /// wrapper around one array. Recheck the actual encoded bytes before sending.
    pub(super) fn batches(
        records: &[Value],
        reserve: usize,
        wrap: impl Fn(&[Value]) -> Value,
    ) -> Result<Vec<Vec<u8>>, ExportError> {
        let overhead = encode(&wrap(&[]))?.len() + reserve;
        let mut start = 0;
        let mut len = overhead;
        let mut batches = Vec::new();
        for (i, item) in records.iter().enumerate() {
            let cost = encode(item)?.len();
            if overhead + cost > LIMIT {
                return Err(RedactionViolation);
            }
            if len + cost + usize::from(i != start) > LIMIT {
                batches.push(encode(&wrap(&records[start..i]))?);
                start = i;
                len = overhead;
            }
            len += cost + usize::from(i != start);
        }
        if start < records.len() {
            batches.push(encode(&wrap(&records[start..]))?);
        }
        Ok(batches)
    }

    pub(super) fn encode(value: &Value) -> Result<Vec<u8>, ExportError> {
        let bytes = serde_json::to_vec(value).map_err(|_| RedactionViolation)?;
        if bytes.len() > LIMIT {
            return Err(RedactionViolation);
        }
        Ok(bytes)
    }

    pub(super) fn validate_key(key: &str) -> Result<(), ExportError> {
        if key.is_empty()
            || key.len() > 8192
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
        {
            return Err(InvalidConfig);
        }
        Ok(())
    }

    pub(super) fn endpoint(raw: &str, sentry: bool) -> Result<Url, ExportError> {
        if raw.len() > 8192
            || raw.contains(['\\', '?', '#', '%'])
            || raw.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(InvalidConfig);
        }
        let url = Url::parse(raw).map_err(|_| InvalidConfig)?;
        let (_, rest) = raw.split_once("://").ok_or(InvalidConfig)?;
        let authority = rest.split('/').next().ok_or(InvalidConfig)?;
        if !url.has_host()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || authority.matches('@').count() != usize::from(sentry)
            || sentry == url.username().is_empty()
            || rest.split('/').any(|s| matches!(s, "." | ".."))
        {
            return Err(InvalidConfig);
        }
        let host = authority.rsplit('@').next().ok_or(InvalidConfig)?;
        match url.scheme() {
            "https" => {}
            "http"
                if url.host_str() == Some("127.0.0.1")
                    && url
                        .port()
                        .is_some_and(|p| p > 0 && host == format!("127.0.0.1:{p}")) => {}
            _ => return Err(InvalidConfig),
        }
        Ok(url)
    }

    pub(super) enum Ack {
        #[cfg(feature = "export-otlp")]
        Logs,
        #[cfg(feature = "export-otlp")]
        Traces,
        #[cfg(feature = "export-sentry")]
        Envelope(String),
        #[cfg(feature = "export-posthog")]
        Batch(String),
    }

    impl Ack {
        fn auth_slot(&self) -> Option<&'static str> {
            match self {
                #[cfg(feature = "export-otlp")]
                Self::Logs | Self::Traces => Some("authorization"),
                #[cfg(feature = "export-sentry")]
                Self::Envelope(_) => Some("x-sentry-auth"),
                #[cfg(feature = "export-posthog")]
                Self::Batch(_) => None,
            }
        }

        fn content_type(&self) -> &'static str {
            match self {
                #[cfg(feature = "export-sentry")]
                Self::Envelope(_) => "application/x-sentry-envelope",
                #[cfg(any(feature = "export-otlp", feature = "export-posthog"))]
                _ => "application/json",
            }
        }

        fn verify(&self, reply: &Value) -> Result<(), ExportError> {
            if reply.get("error").is_some() {
                return Err(Rejected);
            }
            match self {
                #[cfg(feature = "export-otlp")]
                Self::Logs | Self::Traces => {
                    let fields = reply.as_object().ok_or(Rejected)?;
                    if fields.is_empty() {
                        return Ok(());
                    }
                    let partial = reply["partialSuccess"].as_object().ok_or(Rejected)?;
                    let key = if matches!(self, Self::Logs) {
                        "rejectedLogRecords"
                    } else {
                        "rejectedSpans"
                    };
                    if fields.len() != 1
                        || partial.keys().any(|k| k != key && k != "errorMessage")
                        || partial.get("errorMessage").is_some_and(|v| !v.is_string())
                    {
                        return Err(Rejected);
                    }
                    if let Some(count) = partial.get(key) {
                        let count = count
                            .as_u64()
                            .or_else(|| count.as_str()?.parse().ok())
                            .ok_or(Rejected)?;
                        if count != 0 {
                            return Err(ExportError::PartialRejection);
                        }
                    }
                    Ok(())
                }
                #[cfg(feature = "export-sentry")]
                Self::Envelope(id) if reply["id"].as_str() == Some(id) => Ok(()),
                #[cfg(feature = "export-posthog")]
                Self::Batch(_) if reply["status"] == 1 || reply == 1 => Ok(()),
                #[cfg(any(feature = "export-sentry", feature = "export-posthog"))]
                _ => Err(Rejected),
            }
        }
    }

    pub(super) struct Delivery {
        base: Url,
        auth_value: Option<String>,
        forbidden: Vec<String>,
        requests: Vec<(Ack, Request<Vec<u8>>)>,
    }

    impl Delivery {
        pub(super) fn new(base: Url, auth_value: Option<String>, forbidden: Vec<String>) -> Self {
            let mut forbidden = forbidden;
            // Include the exact escaped spelling for literals containing quotes,
            // backslashes or newlines before scanning compact JSON.
            let escaped: Vec<_> = forbidden
                .iter()
                .filter_map(|literal| {
                    let encoded = json!(literal).to_string();
                    let inner = &encoded[1..encoded.len() - 1];
                    (inner != literal).then(|| inner.to_owned())
                })
                .collect();
            forbidden.extend(escaped);
            Self {
                base,
                auth_value,
                forbidden,
                requests: Vec::new(),
            }
        }

        pub(super) fn queue(
            &mut self,
            suffix: &str,
            ack: Ack,
            body: Vec<u8>,
        ) -> Result<(), ExportError> {
            let url = format!("{}{suffix}", self.base.as_str().trim_end_matches('/'));
            let mut builder = Request::post(url)
                .header(
                    "host",
                    &self.base[Position::BeforeHost..Position::AfterPort],
                )
                .header("content-type", ack.content_type())
                .header(
                    "user-agent",
                    concat!("flight-exporters/", env!("CARGO_PKG_VERSION")),
                )
                .header("content-length", body.len());
            if let Some(value) = &self.auth_value {
                let mut value =
                    ureq::http::HeaderValue::from_str(value).map_err(|_| InvalidConfig)?;
                value.set_sensitive(true);
                builder = builder.header(ack.auth_slot().ok_or(InvalidConfig)?, value);
            }
            self.requests
                .push((ack, builder.body(body).map_err(|_| InvalidConfig)?));
            Ok(())
        }

        fn verify(&self, ack: &Ack, request: &Request<Vec<u8>>) -> Result<(), ExportError> {
            let url = request.uri().to_string();
            if !self.base.username().is_empty() || self.base.password().is_some() {
                return Err(InvalidConfig);
            }
            scan(&url, &self.forbidden)?;
            let mut headers = BTreeMap::new();
            let mut auth_seen = false;
            for (name, value) in request.headers() {
                let value = value.to_str().map_err(|_| RedactionViolation)?;
                if Some(name.as_str()) == ack.auth_slot() {
                    if auth_seen || self.auth_value.as_deref() != Some(value) {
                        return Err(RedactionViolation);
                    }
                    auth_seen = true;
                } else if headers.insert(name.as_str(), value).is_some() {
                    return Err(RedactionViolation);
                }
            }
            scan(
                &serde_json::to_string(&headers).map_err(|_| RedactionViolation)?,
                &self.forbidden,
            )?;
            if auth_seen != self.auth_value.is_some()
                || headers.len() != 4
                || headers.get("host").copied()
                    != Some(&self.base[Position::BeforeHost..Position::AfterPort])
                || headers.get("content-type").copied() != Some(ack.content_type())
                || !headers.contains_key("user-agent")
                || headers.get("content-length").copied()
                    != Some(request.body().len().to_string().as_str())
            {
                return Err(RedactionViolation);
            }
            let text = std::str::from_utf8(request.body()).map_err(|_| RedactionViolation)?;
            match ack {
                #[cfg(feature = "export-posthog")]
                Ack::Batch(key) => super::posthog::verify(text, key, &self.forbidden),
                #[cfg(feature = "export-sentry")]
                Ack::Envelope(id) => super::sentry::verify(text, id, &self.forbidden),
                #[cfg(feature = "export-otlp")]
                Ack::Logs | Ack::Traces => scan_json(text, &self.forbidden),
            }
        }

        pub(super) fn send(self) -> Result<(), ExportError> {
            #[cfg(test)]
            let mut plan = self;
            #[cfg(not(test))]
            let plan = self;
            #[cfg(test)]
            if let Some(hook) = BEFORE_GUARD.take() {
                hook(&mut plan.requests.last_mut().ok_or(InvalidRecording)?.1);
            }
            for (ack, request) in &plan.requests {
                plan.verify(ack, request)?;
            }
            let agent = client(RootCerts::WebPki, plan.base.scheme() == "https");
            for (ack, request) in plan.requests {
                let mut response = agent.run(request).map_err(|_| ExportError::Transport)?;
                if !response.status().is_success() {
                    return Err(Rejected);
                }
                let bytes = response
                    .body_mut()
                    .with_config()
                    .limit(LIMIT as u64 + 1)
                    .read_to_vec()
                    .map_err(|_| Rejected)?;
                if bytes.len() > LIMIT {
                    return Err(Rejected);
                }
                ack.verify(&serde_json::from_slice(&bytes).map_err(|_| Rejected)?)?;
            }
            Ok(())
        }
    }

    pub(super) fn scan(text: &str, forbidden: &[String]) -> Result<(), ExportError> {
        if text.len() > LIMIT
            || !redact::scan_for_secrets(text).is_empty()
            || !redact::scan_literals(text, forbidden).is_empty()
            || forbidden.iter().any(|s| !s.is_empty() && text.contains(s))
        {
            return Err(RedactionViolation);
        }
        Ok(())
    }

    pub(super) fn scan_json(text: &str, forbidden: &[String]) -> Result<(), ExportError> {
        scan(text, forbidden)?;
        let value: Value = serde_json::from_str(text).map_err(|_| RedactionViolation)?;
        if encode(&value)? != text.as_bytes() || contains_literal(&value, forbidden) {
            return Err(RedactionViolation);
        }
        Ok(())
    }

    // Structured attributes can be embedded as JSON strings in a second
    // document. Check decoded string contents as well as their wire spelling.
    fn contains_literal(value: &Value, forbidden: &[String]) -> bool {
        match value {
            Value::Object(fields) => fields.values().any(|v| contains_literal(v, forbidden)),
            Value::Array(items) => items.iter().any(|v| contains_literal(v, forbidden)),
            Value::String(s) => forbidden
                .iter()
                .any(|literal| !literal.is_empty() && s.contains(literal)),
            _ => false,
        }
    }

    #[cfg(test)]
    type BeforeGuard = fn(&mut Request<Vec<u8>>);

    #[cfg(test)]
    thread_local! {
        static BEFORE_GUARD: std::cell::Cell<Option<BeforeGuard>> = const { std::cell::Cell::new(None) };
    }

    #[cfg(all(test, feature = "export-otlp"))]
    #[test]
    fn final_request_is_checked_before_the_first_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = endpoint(&format!("http://{}", listener.local_addr().unwrap()), false).unwrap();
        let credential = || ["opaque", "test", "credential"].join("-");
        let cases: [BeforeGuard; 4] = [
            |request| {
                let token = format!("sk-{}", "a".repeat(32));
                *request.body_mut() = json!({"value":token}).to_string().into_bytes();
                let length = request.body().len().into();
                request.headers_mut().insert("content-length", length);
            },
            |request| {
                let value = ["opaque", "test", "credential"].join("-");
                request
                    .headers_mut()
                    .insert("user-agent", value.parse().unwrap());
            },
            |request| {
                request
                    .headers_mut()
                    .append("authorization", "unexpected".parse().unwrap());
            },
            |request| {
                request
                    .headers_mut()
                    .insert("authorization", "changed".parse().unwrap());
            },
        ];
        for hook in cases {
            let mut plan = Delivery::new(
                url.clone(),
                Some(format!("Bearer {}", credential())),
                vec![credential()],
            );
            plan.queue("/v1/logs", Ack::Logs, b"{}".to_vec()).unwrap();
            plan.queue("/v1/traces", Ack::Traces, b"{}".to_vec())
                .unwrap();
            BEFORE_GUARD.set(Some(hook));
            assert_eq!(plan.send(), Err(RedactionViolation));
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
    }

    #[cfg(test)]
    #[test]
    fn plaintext_requires_the_exact_loopback_host_and_port() {
        for raw in [
            "http://example.invalid:8080",
            "http://localhost:8080",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "https://example.invalid/?x=1",
            "https://example.invalid/#bad",
            "https://user@example.invalid",
            "https://example.invalid/../api",
        ] {
            assert!(endpoint(raw, false).is_err());
        }
        assert!(endpoint("https://example.invalid", false).is_ok());
    }

    #[cfg(test)]
    #[test]
    fn records_split_at_whole_item_boundaries() {
        let items = vec![json!("x".repeat(LIMIT / 2)); 2];
        let bodies = batches(&items, 0, |chunk| json!({"records":chunk})).unwrap();
        assert_eq!(bodies.len(), 2);
        for body in bodies {
            assert!(body.len() <= LIMIT);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap()["records"],
                json!([items[0]])
            );
        }
        assert_eq!(
            batches(&[json!("x".repeat(LIMIT))], 0, |chunk| json!(chunk)),
            Err(RedactionViolation)
        );
    }
}
