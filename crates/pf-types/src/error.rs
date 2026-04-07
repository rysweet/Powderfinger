use thiserror::Error;

#[derive(Error, Debug)]
pub enum PfError {
    #[error("CWE not found: {0}")]
    CweNotFound(String),
    #[error("Invalid CWE ID format: {0}")]
    InvalidCweId(String),
    #[error("Template generation failed: {0}")]
    TemplateGenerationFailed(String),
    #[error("Deployment failed: {0}")]
    DeploymentFailed(String),
    #[error("Validation failed: {0}")]
    ValidationFailed(String),
    #[error("Composition failed: {0}")]
    CompositionFailed(String),
    #[error("Catalog error: {0}")]
    CatalogError(String),
    #[error("Serialization error: {0}")]
    SerializationError(#[from] serde_json::Error),
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),
}

pub type PfResult<T> = Result<T, PfError>;
