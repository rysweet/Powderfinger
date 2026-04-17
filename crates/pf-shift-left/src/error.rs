use thiserror::Error;

#[derive(Debug, Error)]
pub enum ShiftLeftError {
    #[error("auth: {0}")]
    Auth(String),
    #[error("arm: {0}")]
    Arm(String),
    #[error("defender: {0}")]
    Defender(String),
    #[error("eventgrid: {0}")]
    EventGrid(String),
    #[error("scan: {0}")]
    Scan(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}
