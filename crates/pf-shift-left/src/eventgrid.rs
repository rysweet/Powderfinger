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

/// Parse a request body as an array of events in either CE 1.0 or legacy form.
pub fn parse_events(_body: &[u8]) -> Result<Vec<ParsedEvent>, crate::ShiftLeftError> {
    unimplemented!("eventgrid::parse_events")
}
