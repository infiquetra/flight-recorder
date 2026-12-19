//! PostHog batch analytics.

use crate::{
    ExportError, ExportPrivacy,
    transport::{self, Ack, Delivery},
};
use flight_recorder::{ScrubAllowlist, query::Recording, redact};
use serde_json::{Value, json};

pub struct Config {
    pub endpoint: String,
    pub api_key: String,
    pub recording_secrets: Vec<String>,
}
masked_config!();

pub fn export(
    recording: &Recording,
    config: &Config,
    privacy: ExportPrivacy,
    list: &ScrubAllowlist,
) -> Result<(), ExportError> {
    let url = transport::endpoint(&config.endpoint, false)?;
    transport::validate_key(&config.api_key)?;
    let mut forbidden = config.recording_secrets.clone();
    forbidden.push(config.api_key.clone());
    let mut delivery = Delivery::new(url, None, forbidden);
    let mut batch = transport::project(recording, privacy, list)?;
    for row in &mut batch {
        row["distinct_id"] = row["flight_id"].clone();
        *row = json!({"event": row["event_name"], "properties": row});
    }
    for body in transport::batches(
        &batch,
        0,
        |items| json!({"api_key":config.api_key,"batch":items}),
    )? {
        delivery.queue("/batch/", Ack::Batch(config.api_key.clone()), body)?;
    }
    delivery.send()
}

pub(super) fn verify(text: &str, key: &str, forbidden: &[String]) -> Result<(), ExportError> {
    use ExportError::RedactionViolation;
    if text.len() > transport::LIMIT {
        return Err(RedactionViolation);
    }
    let mut wire: Value = serde_json::from_str(text).map_err(|_| RedactionViolation)?;
    // Our encoder emits compact JSON. Byte equality also rejects duplicate
    // fields, which a map deserializer alone would silently overwrite.
    if !wire.as_object().is_some_and(|map| map.len() == 2)
        || wire["api_key"] != key
        || !wire["batch"].is_array()
        || transport::encode(&wire)? != text.as_bytes()
    {
        return Err(RedactionViolation);
    }
    transport::scan_json(&wire["batch"].to_string(), forbidden)?;
    // Compare the raw wire scan to the exact configured slot in isolation.
    // Rules are deduplicated by the scanner, so independently scan every
    // remaining byte with that verified slot replaced, even when rules match.
    let slot = json!({"api_key":key}).to_string();
    if redact::scan_for_secrets(text) != redact::scan_for_secrets(&slot) {
        return Err(RedactionViolation);
    }
    wire["api_key"] = redact::REDACTED.into();
    transport::scan_json(&wire.to_string(), forbidden)
}

#[test]
fn only_the_exact_top_level_auth_slot_is_permitted() {
    let token = format!("phc_{}", "x".repeat(32));
    let forbidden = std::slice::from_ref(&token);
    let valid = json!({"api_key":token,"batch":[{"event":"start"}]}).to_string();
    assert!(!redact::scan_for_secrets(&valid).is_empty());
    verify(&valid, &token, forbidden).unwrap();
    for body in [
        format!(r#"{{"api_key":"{token}","api_key":"{token}","batch":[]}}"#),
        format!(r#"{{"api_key":"{token}","batch":[],"batch":[]}}"#),
        json!({"api_key":token,"batch":[],"extra":true}).to_string(),
        json!({"api_key":"wrong","batch":[]}).to_string(),
        json!({"api_key":token,"batch":{}}).to_string(),
        json!({"api_key":token,"batch":[{"value":token}]}).to_string(),
        json!({"api_key":token,"batch":[{"api_key": "unexpected"}]}).to_string(),
    ] {
        assert_eq!(
            verify(&body, &token, forbidden),
            Err(ExportError::RedactionViolation)
        );
    }
}
