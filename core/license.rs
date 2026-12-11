//! Offline-Verifiable ECDSA P-256 Commercial License Engine for Aegis-Graph.
//!
//! Enables the copyright holder to issue cryptographically signed commercial license tokens
//! (`AEGIS-LIC-V1.<payload_b64url>.<sig_b64url>`) to paying Startup, Enterprise, and OEM
//! customers without requiring phone-home telemetry.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{AegisError, AegisResult};

pub const LICENSE_PREFIX: &str = "AEGIS-LIC-V1";
pub const COMMERCIAL_LICENSE_URL: &str =
    "https://github.com/bizzono/aegis-graph/blob/main/COMMERCIAL_LICENSE.md";

/// Commercial license tiers available for purchase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LicenseTier {
    Pro,
    Enterprise,
    Oem,
}

impl LicenseTier {
    pub fn parse(raw: &str) -> AegisResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pro" | "startup" => Ok(LicenseTier::Pro),
            "enterprise" | "ent" => Ok(LicenseTier::Enterprise),
            "oem" | "redistributable" => Ok(LicenseTier::Oem),
            other => Err(AegisError::Config(format!(
                "Invalid commercial license tier '{}' (expected: pro, enterprise, oem)",
                other
            ))),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            LicenseTier::Pro => "pro",
            LicenseTier::Enterprise => "enterprise",
            LicenseTier::Oem => "oem",
        }
    }
}

/// Signed claims embedded inside an `AEGIS-LIC-V1` commercial license token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommercialLicenseClaims {
    pub license_id: String,
    pub licensee_org: String,
    pub licensee_email: String,
    pub tier: LicenseTier,
    /// `0` means unlimited production runtime hosts.
    pub max_runtime_hosts: u32,
    pub issued_at: String,
    pub expires_at: String,
    pub features: Vec<String>,
}

/// Generates an ECDSA P-256 vendor master keypair `(private_pkcs8_pem, public_spki_pem)`
/// used exclusively by the Aegis-Graph copyright holder to sign commercial license tokens.
pub fn generate_vendor_license_keypair() -> AegisResult<(String, String)> {
    let sk = SigningKey::random(&mut OsRng);
    let vk = VerifyingKey::from(&sk);
    let priv_pem = sk
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| AegisError::Crypto(format!("Failed encoding vendor private key: {}", e)))?
        .to_string();
    let pub_pem = vk
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| AegisError::Crypto(format!("Failed encoding vendor public key: {}", e)))?;
    Ok((priv_pem, pub_pem))
}

/// Issues a signed offline-verifiable commercial license token for a paying customer.
pub fn issue_commercial_license(
    vendor_private_key_pem: &str,
    licensee_org: String,
    licensee_email: String,
    tier: LicenseTier,
    max_runtime_hosts: u32,
    validity_days: u32,
) -> AegisResult<(String, CommercialLicenseClaims)> {
    let sk = SigningKey::from_pkcs8_pem(vendor_private_key_pem)
        .map_err(|e| AegisError::Crypto(format!("Invalid vendor signing key PEM: {}", e)))?;

    let now = Utc::now();
    let expires = now + ChronoDuration::days(validity_days.max(1) as i64);
    let features = match tier {
        LicenseTier::Pro => vec![
            "commercial_production".into(),
            "crown_jewel_enclave".into(),
            "tee_sealing".into(),
            "polymorphic_jit".into(),
        ],
        LicenseTier::Enterprise => vec![
            "commercial_production".into(),
            "crown_jewel_enclave".into(),
            "tee_sealing".into(),
            "polymorphic_jit".into(),
            "vault_and_aws_kms".into(),
            "unlimited_hosts".into(),
            "enterprise_sla".into(),
        ],
        LicenseTier::Oem => vec![
            "commercial_production".into(),
            "crown_jewel_enclave".into(),
            "tee_sealing".into(),
            "polymorphic_jit".into(),
            "vault_and_aws_kms".into(),
            "oem_redistribution".into(),
        ],
    };

    let claims = CommercialLicenseClaims {
        license_id: format!("lic_{}", Uuid::new_v4().simple()),
        licensee_org,
        licensee_email,
        tier,
        max_runtime_hosts,
        issued_at: now.to_rfc3339(),
        expires_at: expires.to_rfc3339(),
        features,
    };

    let payload_json = serde_json::to_vec(&claims)?;
    let payload_b64 = B64URL.encode(&payload_json);
    let signing_input = format!("{}.{}", LICENSE_PREFIX, payload_b64);
    let sig: Signature = sk.sign(signing_input.as_bytes());
    let sig_b64 = B64URL.encode(sig.to_bytes());

    let token = format!("{}.{}", signing_input, sig_b64);
    Ok((token, claims))
}

/// Cryptographically verifies a signed `AEGIS-LIC-V1` commercial license token offline.
pub fn verify_commercial_license(
    token: &str,
    vendor_public_key_pem: &str,
) -> AegisResult<CommercialLicenseClaims> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 || parts[0] != LICENSE_PREFIX {
        return Err(AegisError::PolicyDenied(
            "Malformed commercial license token (expected AEGIS-LIC-V1.<payload>.<sig>)".into(),
        ));
    }

    let vk = VerifyingKey::from_public_key_pem(vendor_public_key_pem)
        .map_err(|e| AegisError::Crypto(format!("Invalid vendor public key PEM: {}", e)))?;

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = B64URL
        .decode(parts[2])
        .map_err(|e| AegisError::PolicyDenied(format!("Invalid license signature b64: {}", e)))?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|e| AegisError::PolicyDenied(format!("Malformed ECDSA license signature: {}", e)))?;

    vk.verify(signing_input.as_bytes(), &sig).map_err(|_| {
        AegisError::PolicyDenied(
            "Commercial license signature verification FAILED (forged or tampered token)".into(),
        )
    })?;

    let payload_bytes = B64URL
        .decode(parts[1])
        .map_err(|e| AegisError::PolicyDenied(format!("Invalid license payload b64: {}", e)))?;
    let claims: CommercialLicenseClaims = serde_json::from_slice(&payload_bytes)?;

    let expires = DateTime::parse_from_rfc3339(&claims.expires_at)
        .map_err(|e| AegisError::PolicyDenied(format!("Invalid license expires_at: {}", e)))?
        .with_timezone(&Utc);
    if Utc::now() > expires {
        return Err(AegisError::PolicyDenied(format!(
            "Commercial license '{}' for '{}' EXPIRED on {}",
            claims.license_id, claims.licensee_org, claims.expires_at
        )));
    }

    Ok(claims)
}

/// Logs the active licensing mode cleanly without disrupting noncommercial/evaluation workflows.
pub fn log_active_license_notice() {
    if let (Ok(token), Ok(pub_path)) = (
        std::env::var("AEGIS_COMMERCIAL_LICENSE_KEY"),
        std::env::var("AEGIS_LICENSE_PUBKEY_PATH"),
    ) {
        if let Ok(pub_pem) = std::fs::read_to_string(&pub_path) {
            if let Ok(claims) = verify_commercial_license(&token, &pub_pem) {
                tracing::info!(
                    "[LICENSE] Commercial License Verified: {} (tier={}, valid_until={})",
                    claims.licensee_org,
                    claims.tier.as_str(),
                    claims.expires_at
                );
                return;
            }
        }
    }
    tracing::info!(
        "[LICENSE] Noncommercial Edition (free for personal, academic & 30-day eval). Commercial/business use requires a paid license -> {}",
        COMMERCIAL_LICENSE_URL
    );
}
