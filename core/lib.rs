pub mod bundle;
pub mod ca_provider;
pub mod ca_server;
pub mod enclave;
pub mod license;
pub mod policy;
pub mod polymorph;
pub mod runtime;
pub mod shatter;
pub mod tee_attestation;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum AegisError {
    #[error("Cryptographic error: {0}")]
    Crypto(String),

    #[error("PKI / CA provider error: {0}")]
    CaProvider(String),

    #[error("Policy denied: {0}")]
    PolicyDenied(String),

    #[error("Certificate revoked: {0}")]
    CertRevoked(String),

    #[error("Scope violation: {0}")]
    ScopeViolation(String),

    #[error("Crown-Jewel Enclave-Only violation: {0}")]
    CrownJewelViolation(String),

    #[error("Rate limit exceeded: {0}")]
    RateLimited(String),

    #[error("Wasm shatter / parse error: {0}")]
    Wasm(String),

    #[error("Runtime execution error: {0}")]
    Runtime(String),

    #[error("Enclave execution error: {0}")]
    Enclave(String),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

pub type AegisResult<T> = Result<T, AegisError>;
