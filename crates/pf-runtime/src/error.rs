use thiserror::Error;

/// Errors for runtime threat detection operations.
#[derive(Error, Debug)]
pub enum RuntimeError {
    #[error("Azure Monitor API error: {0}")]
    ApiError(String),

    #[error("authentication failed: {0}")]
    AuthError(String),

    #[error("invalid log entry: {0}")]
    ParseError(String),

    #[error("HTTP error: {0}")]
    HttpError(#[from] reqwest::Error),

    #[error("JSON error: {0}")]
    JsonError(#[from] serde_json::Error),
}

pub type RuntimeResult<T> = Result<T, RuntimeError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display() {
        let e = RuntimeError::ApiError("rate limited".into());
        assert!(e.to_string().contains("rate limited"));
    }

    #[test]
    fn test_parse_error() {
        let e = RuntimeError::ParseError("missing field".into());
        assert!(e.to_string().contains("missing field"));
    }

    #[test]
    fn test_auth_error() {
        let e = RuntimeError::AuthError("token expired".into());
        assert!(e.to_string().contains("token expired"));
    }

    #[test]
    fn test_json_error_from() {
        let json_err = serde_json::from_str::<String>("invalid").unwrap_err();
        let e: RuntimeError = json_err.into();
        assert!(matches!(e, RuntimeError::JsonError(_)));
    }
}
