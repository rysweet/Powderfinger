//! Event Grid CloudEvents 1.0 + legacy schema parsing.

use serde::{Deserialize, Serialize};

pub const VALIDATION_EVENT_TYPE: &str = "Microsoft.EventGrid.SubscriptionValidationEvent";
pub const RESOURCE_WRITE_SUCCESS_TYPE: &str = "Microsoft.Resources.ResourceWriteSuccess";

/// Unified, schema-agnostic event view used after parsing either CE 1.0 or
/// legacy Event Grid envelopes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedEvent {
    pub event_type: String,
    pub data: serde_json::Value,
}

impl ParsedEvent {
    pub fn validation_code(&self) -> Option<String> {
        self.data
            .get("validationCode")
            .and_then(|v| v.as_str())
            .map(String::from)
    }

    pub fn resource_uri(&self) -> Option<String> {
        self.data
            .get("resourceUri")
            .and_then(|v| v.as_str())
            .map(String::from)
    }

    pub fn resource_provider(&self) -> Option<String> {
        self.data
            .get("resourceProvider")
            .and_then(|v| v.as_str())
            .map(String::from)
    }
}

/// Parse a request body as an array (or single object) of events in either
/// CloudEvents 1.0 or legacy Event Grid envelope form.
pub fn parse_events(body: &[u8]) -> Result<Vec<ParsedEvent>, crate::ShiftLeftError> {
    let v: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| crate::ShiftLeftError::EventGrid(format!("invalid json: {e}")))?;
    let arr: Vec<&serde_json::Value> = match &v {
        serde_json::Value::Array(items) => items.iter().collect(),
        serde_json::Value::Object(_) => vec![&v],
        _ => {
            return Err(crate::ShiftLeftError::EventGrid(
                "body must be an object or array".into(),
            ));
        }
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        // CloudEvents 1.0 uses `type`; legacy Event Grid uses `eventType`.
        let event_type = item
            .get("type")
            .and_then(|x| x.as_str())
            .or_else(|| item.get("eventType").and_then(|x| x.as_str()));
        let event_type_str = match event_type {
            Some(t) => t.to_string(),
            None => {
                tracing::warn!("event missing both 'type' and 'eventType' fields");
                String::new()
            }
        };
        let data = item.get("data").cloned().unwrap_or(serde_json::Value::Null);
        out.push(ParsedEvent {
            event_type: event_type_str,
            data,
        });
    }
    Ok(out)
}
