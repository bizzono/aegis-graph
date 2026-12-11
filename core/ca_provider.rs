use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateRevocationListParams, DnType,
    ExtendedKeyUsagePurpose, Ia5String, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose,
    RevocationReason, RevokedCertParams, SanType, SerialNumber, PKCS_ECDSA_P256_SHA256,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use time::OffsetDateTime;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;

use crate::bundle::{
    parse_x509_cert_pem, sha256_hex, unwrap_dek_with_private_key_pem, wrap_dek_with_cert_pem,
    WrappedDek, SCHEME_AWS_KMS, SCHEME_VAULT_TRANSIT,
};
use crate::{AegisError, AegisResult};

type HmacSha256 = Hmac<Sha256>;

/// Subject / SAN role claim enforced by the CA Policy Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CertRole {
    Runtime,
    Auditor,
    Admin,
}

impl CertRole {
    pub fn as_str(self) -> &'static str {
        match self {
            CertRole::Runtime => "runtime",
            CertRole::Auditor => "auditor",
            CertRole::Admin => "admin",
        }
    }

    pub fn parse(raw: &str) -> AegisResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "runtime" | "role=runtime" | "urn:aegis:role:runtime" => Ok(CertRole::Runtime),
            "auditor" | "role=auditor" | "urn:aegis:role:auditor" => Ok(CertRole::Auditor),
            "admin" | "role=admin" | "urn:aegis:role:admin" => Ok(CertRole::Admin),
            other => Err(AegisError::PolicyDenied(format!(
                "Unknown certificate role '{}'",
                other
            ))),
        }
    }

    pub fn san_uri(self) -> String {
        format!("urn:aegis:role:{}", self.as_str())
    }
}

impl std::fmt::Display for CertRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertIssueRequest {
    pub common_name: String,
    pub role: CertRole,
    pub validity_days: u32,
    pub host_fingerprint: Option<String>,
    pub san_dns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedCertBundle {
    pub serial_hex: String,
    pub role: CertRole,
    pub common_name: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_cert_pem: String,
    pub not_before: String,
    pub not_after: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedClientIdentity {
    pub serial_hex: String,
    pub common_name: String,
    pub role: CertRole,
    pub san_uris: Vec<String>,
    pub cert_fingerprint_sha256: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationRecord {
    pub serial_hex: String,
    pub revoked_at: DateTime<Utc>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum RevocationStatus {
    Good,
    Revoked {
        revoked_at: DateTime<Utc>,
        reason: String,
    },
}

/// Configuration block `[ca_provider]` loaded from `aegis.policy.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaProviderConfig {
    #[serde(default = "default_backend")]
    pub backend: String,
    #[serde(default = "default_ca_cn")]
    pub ca_common_name: String,
    #[serde(default = "default_ca_org")]
    pub ca_organization: String,
    #[serde(default = "default_ca_cert_path")]
    pub ca_cert_path: PathBuf,
    #[serde(default = "default_ca_key_path")]
    pub ca_key_path: PathBuf,
    #[serde(default = "default_server_cert_path")]
    pub server_cert_path: PathBuf,
    #[serde(default = "default_server_key_path")]
    pub server_key_path: PathBuf,

    // Custom PEM chain provider fields
    pub root_cert_path: Option<PathBuf>,
    pub intermediate_cert_path: Option<PathBuf>,
    pub signing_key_path: Option<PathBuf>,

    // HashiCorp Vault Transit/PKI provider fields
    pub vault_addr: Option<String>,
    pub vault_token_env: Option<String>,
    pub vault_transit_mount: Option<String>,
    pub vault_transit_key: Option<String>,
    pub vault_pki_mount: Option<String>,
    pub vault_pki_role: Option<String>,

    // AWS KMS provider fields
    pub aws_region: Option<String>,
    pub aws_kms_key_id: Option<String>,
    pub aws_kms_endpoint: Option<String>,
}

fn default_backend() -> String {
    "builtin".to_string()
}
fn default_ca_cn() -> String {
    "Aegis-Graph Root CA".to_string()
}
fn default_ca_org() -> String {
    "Aegis Security Systems".to_string()
}
fn default_ca_cert_path() -> PathBuf {
    PathBuf::from("./ca_state/ca.crt.pem")
}
fn default_ca_key_path() -> PathBuf {
    PathBuf::from("./ca_state/ca.key.pem")
}
fn default_server_cert_path() -> PathBuf {
    PathBuf::from("./ca_state/server.crt.pem")
}
fn default_server_key_path() -> PathBuf {
    PathBuf::from("./ca_state/server.key.pem")
}

impl Default for CaProviderConfig {
    fn default() -> Self {
        Self {
            backend: default_backend(),
            ca_common_name: default_ca_cn(),
            ca_organization: default_ca_org(),
            ca_cert_path: default_ca_cert_path(),
            ca_key_path: default_ca_key_path(),
            server_cert_path: default_server_cert_path(),
            server_key_path: default_server_key_path(),
            root_cert_path: None,
            intermediate_cert_path: None,
            signing_key_path: None,
            vault_addr: None,
            vault_token_env: Some("VAULT_TOKEN".to_string()),
            vault_transit_mount: Some("transit".to_string()),
            vault_transit_key: Some("aegis-master-kek".to_string()),
            vault_pki_mount: Some("pki".to_string()),
            vault_pki_role: Some("aegis-workload".to_string()),
            aws_region: Some("us-east-1".to_string()),
            aws_kms_key_id: None,
            aws_kms_endpoint: None,
        }
    }
}

/// Extracts X.509 identity, role claims (`role=runtime` / `role=auditor` / `role=admin`),
/// serial number, and validity window from a DER-encoded client certificate.
pub fn extract_client_identity(cert_der: &[u8]) -> AegisResult<VerifiedClientIdentity> {
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| AegisError::PolicyDenied(format!("Malformed client X.509 DER: {}", e)))?;

    let serial_hex = hex::encode(cert.raw_serial()).to_ascii_lowercase();
    let common_name = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|v| v.as_str().ok())
        .unwrap_or("unknown")
        .to_string();

    let mut san_uris = Vec::new();
    let mut role: Option<CertRole> = None;

    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            if let GeneralName::URI(uri) = name {
                san_uris.push(uri.to_string());
                if let Ok(parsed) = CertRole::parse(uri) {
                    role = Some(parsed);
                }
            }
        }
    }

    // Fallback: inspect Subject OU (`OU=role=runtime` / `OU=role=auditor` / `OU=role=admin`).
    if role.is_none() {
        for ou in cert.subject().iter_organizational_unit() {
            if let Ok(ou_str) = ou.as_str() {
                if let Ok(parsed) = CertRole::parse(ou_str) {
                    role = Some(parsed);
                    break;
                }
            }
        }
    }

    let role = role.ok_or_else(|| {
        AegisError::PolicyDenied(
            "Client certificate missing required Aegis role claim in SAN URI (urn:aegis:role:*) or OU (role=*)".into(),
        )
    })?;

    Ok(VerifiedClientIdentity {
        serial_hex,
        common_name,
        role,
        san_uris,
        cert_fingerprint_sha256: sha256_hex(cert_der),
        not_before_unix: cert.validity().not_before.timestamp(),
        not_after_unix: cert.validity().not_after.timestamp(),
    })
}

/// Normalizes a certificate serial string (strips colons/spaces/0x and lowercases).
pub fn normalize_serial_hex(serial: &str) -> String {
    let cleaned = serial
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .replace([':', ' ', '-'], "")
        .to_ascii_lowercase();
    if cleaned.len() % 2 == 1 {
        format!("0{}", cleaned)
    } else {
        cleaned
    }
}

/// Persistent + in-memory certificate revocation registry with RFC 5280 CRL export.
pub struct RevocationStore {
    db_path: PathBuf,
    crl_path: PathBuf,
    entries: RwLock<HashMap<String, RevocationRecord>>,
}

impl RevocationStore {
    pub fn load_or_init(db_path: PathBuf, crl_path: PathBuf) -> AegisResult<Self> {
        let mut map = HashMap::new();
        if db_path.exists() {
            let content = std::fs::read_to_string(&db_path)?;
            if !content.trim().is_empty() {
                let records: Vec<RevocationRecord> = serde_json::from_str(&content)?;
                for rec in records {
                    map.insert(normalize_serial_hex(&rec.serial_hex), rec);
                }
            }
        }
        Ok(Self {
            db_path,
            crl_path,
            entries: RwLock::new(map),
        })
    }

    pub fn check(&self, serial_hex: &str) -> RevocationStatus {
        let norm = normalize_serial_hex(serial_hex);
        let guard = self.entries.read().unwrap();
        match guard.get(&norm) {
            Some(rec) => RevocationStatus::Revoked {
                revoked_at: rec.revoked_at,
                reason: rec.reason.clone(),
            },
            None => RevocationStatus::Good,
        }
    }

    pub fn list(&self) -> Vec<RevocationRecord> {
        self.entries.read().unwrap().values().cloned().collect()
    }

    pub fn revoke(&self, serial_hex: &str, reason: &str) -> AegisResult<RevocationRecord> {
        let norm = normalize_serial_hex(serial_hex);
        let rec = RevocationRecord {
            serial_hex: norm.clone(),
            revoked_at: Utc::now(),
            reason: reason.to_string(),
        };
        {
            let mut guard = self.entries.write().unwrap();
            guard.insert(norm, rec.clone());
            self.persist_locked(&guard)?;
        }
        Ok(rec)
    }

    fn persist_locked(&self, guard: &HashMap<String, RevocationRecord>) -> AegisResult<()> {
        if let Some(parent) = self.db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let records: Vec<&RevocationRecord> = guard.values().collect();
        std::fs::write(&self.db_path, serde_json::to_string_pretty(&records)?)?;
        Ok(())
    }

    /// Writes a signed RFC 5280 X.509 CRL PEM file to `self.crl_path` and returns the PEM string.
    pub fn write_signed_crl(&self, ca_cert: &Certificate, ca_key: &KeyPair) -> AegisResult<String> {
        let records = self.list();
        let now = OffsetDateTime::now_utc();
        let next_update = now + time::Duration::days(7);

        let mut revoked_certs = Vec::with_capacity(records.len());
        for rec in &records {
            if let Ok(bytes) = hex::decode(&rec.serial_hex) {
                let rev_time = OffsetDateTime::from_unix_timestamp(rec.revoked_at.timestamp())
                    .unwrap_or(now);
                revoked_certs.push(RevokedCertParams {
                    serial_number: SerialNumber::from_slice(&bytes),
                    revocation_time: rev_time,
                    reason_code: Some(RevocationReason::KeyCompromise),
                    invalidity_date: None,
                });
            }
        }

        let crl_params = CertificateRevocationListParams {
            this_update: now,
            next_update,
            crl_number: SerialNumber::from(Utc::now().timestamp() as u64),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: KeyIdMethod::Sha256,
        };
        let crl = crl_params
            .signed_by(ca_cert, ca_key)
            .map_err(|e| AegisError::CaProvider(format!("Failed to sign X.509 CRL: {}", e)))?;
        let crl_pem = crl
            .pem()
            .map_err(|e| AegisError::CaProvider(format!("Failed to encode X.509 CRL PEM: {}", e)))?;

        if let Some(parent) = self.crl_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(&self.crl_path, &crl_pem)?;
        Ok(crl_pem)
    }

    pub fn crl_path(&self) -> &Path {
        &self.crl_path
    }
}

/// Swappable PKI / CA / KMS Provider interface.
///
/// Swap between Built-in X.509 mTLS CA, Custom PEM Root/Intermediate chains,
/// HashiCorp Vault Transit/PKI, or AWS KMS purely via `aegis.policy.toml`.
#[async_trait]
pub trait CaProvider: Send + Sync {
    fn provider_name(&self) -> &'static str;
    fn key_id(&self) -> String;

    /// Returns the trust anchor X.509 PEM certificate (used for mTLS verification & offline DEK wrapping).
    async fn public_cert_pem(&self) -> AegisResult<String>;

    /// Returns `(server_cert_pem, server_key_pem)` for the CA mTLS HTTPS listener.
    async fn server_tls_material(&self) -> AegisResult<(String, String)>;

    /// Envelope-wraps a 32-byte ephemeral DEK under this CA/KMS key.
    async fn wrap_dek(&self, dek: &[u8; 32], aad: &[u8]) -> AegisResult<WrappedDek>;

    /// Unwraps a 32-byte DEK inside the CA/KMS boundary.
    async fn unwrap_dek(&self, wrapped: &WrappedDek, aad: &[u8]) -> AegisResult<Zeroizing<[u8; 32]>>;

    /// Re-wraps a batch of DEKs from this CA/KMS to a new CA X.509 certificate PEM
    /// WITHOUT modifying or re-encrypting any Wasm function bodies, edges, or signatures.
    async fn rewrap_deks(
        &self,
        entries: &[(String, WrappedDek, Vec<u8>)],
        new_cert_pem: &str,
    ) -> AegisResult<(String, String, Vec<(String, WrappedDek)>)> {
        let (_, _, new_fp) = parse_x509_cert_pem(new_cert_pem)?;
        let new_key_id = format!("cert-sha256:{}", &new_fp[..16]);
        let mut out = Vec::with_capacity(entries.len());
        for (label, wrapped, aad) in entries {
            let dek = self.unwrap_dek(wrapped, aad).await?;
            let rewrapped = wrap_dek_with_cert_pem(new_cert_pem, &new_key_id, &dek, aad)?;
            out.push((label.clone(), rewrapped));
        }
        Ok((new_key_id, new_fp, out))
    }

    /// Issues an X.509 client certificate bound to a specific role (`runtime`, `auditor`, `admin`).
    async fn issue_leaf_cert(&self, req: &CertIssueRequest) -> AegisResult<IssuedCertBundle>;

    /// Verifies a peer X.509 client certificate DER against this CA's trust chain and extracts identity.
    fn verify_client_cert(&self, cert_der: &[u8]) -> AegisResult<VerifiedClientIdentity>;

    /// Checks live CRL / OCSP revocation status for a certificate serial.
    async fn check_revocation(&self, serial_hex: &str) -> AegisResult<RevocationStatus>;

    /// Revokes a certificate serial live and updates the CRL.
    async fn revoke_cert(&self, serial_hex: &str, reason: &str) -> AegisResult<RevocationRecord>;

    /// Returns the current RFC 5280 PEM CRL.
    async fn crl_pem(&self) -> AegisResult<String>;
}

// =============================================================================
// 1. Built-in X.509 / mTLS CA Provider (rcgen + P-256 ECIES / RSA-OAEP + CRL)
// =============================================================================

pub struct BuiltinX509CaProvider {
    ca_cert_pem: String,
    ca_key_pem: Zeroizing<String>,
    ca_cert_fp: String,
    key_id: String,
    server_cert_pem: String,
    server_key_pem: Zeroizing<String>,
    revocation_store: Arc<RevocationStore>,
}

impl BuiltinX509CaProvider {
    pub fn init_or_load(
        cfg: &CaProviderConfig,
        revocation_store: Arc<RevocationStore>,
    ) -> AegisResult<Self> {
        for p in [&cfg.ca_cert_path, &cfg.ca_key_path, &cfg.server_cert_path, &cfg.server_key_path]
        {
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
        }

        let (ca_cert_pem, ca_key_pem) =
            if cfg.ca_cert_path.exists() && cfg.ca_key_path.exists() {
                let cert_pem = std::fs::read_to_string(&cfg.ca_cert_path)?;
                let key_pem = Zeroizing::new(std::fs::read_to_string(&cfg.ca_key_path)?);
                (cert_pem, key_pem)
            } else {
                let (cert_pem, key_pem) =
                    generate_self_signed_ca(&cfg.ca_common_name, &cfg.ca_organization)?;
                std::fs::write(&cfg.ca_cert_path, &cert_pem)?;
                std::fs::write(&cfg.ca_key_path, key_pem.as_str())?;
                (cert_pem, key_pem)
            };

        let (_, _, ca_cert_fp) = parse_x509_cert_pem(&ca_cert_pem)?;
        let key_id = format!("builtin-ca:{}", &ca_cert_fp[..16]);

        let (server_cert_pem, server_key_pem) =
            if cfg.server_cert_path.exists() && cfg.server_key_path.exists() {
                let s_cert = std::fs::read_to_string(&cfg.server_cert_path)?;
                let s_key = Zeroizing::new(std::fs::read_to_string(&cfg.server_key_path)?);
                (s_cert, s_key)
            } else {
                let (ca_rcgen, ca_kp) = reconstruct_rcgen_ca(&ca_cert_pem, &ca_key_pem)?;
                let (s_cert, s_key) = generate_server_tls_cert(&ca_rcgen, &ca_kp)?;
                std::fs::write(&cfg.server_cert_path, &s_cert)?;
                std::fs::write(&cfg.server_key_path, s_key.as_str())?;
                (s_cert, s_key)
            };

        // Ensure an up-to-date signed CRL exists on disk immediately.
        let (ca_rcgen, ca_kp) = reconstruct_rcgen_ca(&ca_cert_pem, &ca_key_pem)?;
        let _ = revocation_store.write_signed_crl(&ca_rcgen, &ca_kp)?;

        Ok(Self {
            ca_cert_pem,
            ca_key_pem,
            ca_cert_fp,
            key_id,
            server_cert_pem,
            server_key_pem,
            revocation_store,
        })
    }

    pub fn ca_cert_fingerprint(&self) -> &str {
        &self.ca_cert_fp
    }
}

pub fn generate_self_signed_ca(
    common_name: &str,
    organization: &str,
) -> AegisResult<(String, Zeroizing<String>)> {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_identifier_method = KeyIdMethod::Sha256;
    params.distinguished_name.push(DnType::CommonName, common_name);
    params
        .distinguished_name
        .push(DnType::OrganizationName, organization);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let now = OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::minutes(5);
    params.not_after = now + time::Duration::days(3650);
    params.serial_number = Some(random_serial_number());

    let kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| AegisError::CaProvider(format!("CA keygen failed: {}", e)))?;
    let cert = params
        .self_signed(&kp)
        .map_err(|e| AegisError::CaProvider(format!("CA self-sign failed: {}", e)))?;
    Ok((cert.pem(), Zeroizing::new(kp.serialize_pem())))
}

fn random_serial_number() -> SerialNumber {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    // Keep highest bit clear so ASN.1 INTEGER is always positive without leading 0x00 padding ambiguity.
    bytes[0] &= 0x7F;
    bytes[0] |= 0x01;
    SerialNumber::from_slice(&bytes)
}

fn reconstruct_rcgen_ca(
    ca_cert_pem: &str,
    ca_key_pem: &str,
) -> AegisResult<(Certificate, KeyPair)> {
    let kp = KeyPair::from_pem(ca_key_pem)
        .map_err(|e| AegisError::CaProvider(format!("Failed to parse CA private key: {}", e)))?;
    let mut params = CertificateParams::from_ca_cert_pem(ca_cert_pem)
        .map_err(|e| AegisError::CaProvider(format!("Failed to parse CA cert PEM: {}", e)))?;
    params.key_identifier_method = KeyIdMethod::Sha256;
    let cert = params
        .self_signed(&kp)
        .map_err(|e| AegisError::CaProvider(format!("Failed to load CA signing context: {}", e)))?;
    Ok((cert, kp))
}

fn generate_server_tls_cert(
    ca_cert: &Certificate,
    ca_kp: &KeyPair,
) -> AegisResult<(String, Zeroizing<String>)> {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::NoCa;
    params.key_identifier_method = KeyIdMethod::Sha256;
    params
        .distinguished_name
        .push(DnType::CommonName, "aegis-ca-server");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Aegis-Graph Control Plane");
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.subject_alt_names = vec![
        SanType::DnsName(
            Ia5String::try_from("localhost")
                .map_err(|e| AegisError::CaProvider(format!("Invalid DNS SAN: {}", e)))?,
        ),
        SanType::DnsName(
            Ia5String::try_from("aegis-ca-server")
                .map_err(|e| AegisError::CaProvider(format!("Invalid DNS SAN: {}", e)))?,
        ),
        SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        SanType::IpAddress(IpAddr::V6(Ipv6Addr::LOCALHOST)),
    ];
    let now = OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::minutes(5);
    params.not_after = now + time::Duration::days(365);
    params.serial_number = Some(random_serial_number());

    let server_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| AegisError::CaProvider(format!("Server keygen failed: {}", e)))?;
    let server_cert = params
        .signed_by(&server_kp, ca_cert, ca_kp)
        .map_err(|e| AegisError::CaProvider(format!("Server cert sign failed: {}", e)))?;

    Ok((server_cert.pem(), Zeroizing::new(server_kp.serialize_pem())))
}

#[async_trait]
impl CaProvider for BuiltinX509CaProvider {
    fn provider_name(&self) -> &'static str {
        "builtin"
    }

    fn key_id(&self) -> String {
        self.key_id.clone()
    }

    async fn public_cert_pem(&self) -> AegisResult<String> {
        Ok(self.ca_cert_pem.clone())
    }

    async fn server_tls_material(&self) -> AegisResult<(String, String)> {
        Ok((
            self.server_cert_pem.clone(),
            self.server_key_pem.to_string(),
        ))
    }

    async fn wrap_dek(&self, dek: &[u8; 32], aad: &[u8]) -> AegisResult<WrappedDek> {
        wrap_dek_with_cert_pem(&self.ca_cert_pem, &self.key_id, dek, aad)
    }

    async fn unwrap_dek(&self, wrapped: &WrappedDek, aad: &[u8]) -> AegisResult<Zeroizing<[u8; 32]>> {
        unwrap_dek_with_private_key_pem(&self.ca_key_pem, wrapped, aad)
    }

    async fn issue_leaf_cert(&self, req: &CertIssueRequest) -> AegisResult<IssuedCertBundle> {
        let (ca_rcgen, ca_kp) = reconstruct_rcgen_ca(&self.ca_cert_pem, &self.ca_key_pem)?;

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.key_identifier_method = KeyIdMethod::Sha256;
        params
            .distinguished_name
            .push(DnType::CommonName, &req.common_name);
        params
            .distinguished_name
            .push(DnType::OrganizationalUnitName, format!("role={}", req.role));
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Aegis-Graph Workload");

        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];

        let mut sans = vec![SanType::URI(
            Ia5String::try_from(req.role.san_uri())
                .map_err(|e| AegisError::CaProvider(format!("Invalid role SAN URI: {}", e)))?,
        )];
        if let Some(fp) = &req.host_fingerprint {
            let host_uri = format!("urn:aegis:host:{}", fp);
            sans.push(SanType::URI(
                Ia5String::try_from(host_uri)
                    .map_err(|e| AegisError::CaProvider(format!("Invalid host SAN URI: {}", e)))?,
            ));
        }
        for dns in &req.san_dns {
            sans.push(SanType::DnsName(
                Ia5String::try_from(dns.as_str())
                    .map_err(|e| AegisError::CaProvider(format!("Invalid DNS SAN: {}", e)))?,
            ));
        }
        params.subject_alt_names = sans;

        let now = OffsetDateTime::now_utc();
        let validity_days = req.validity_days.max(1) as i64;
        params.not_before = now - time::Duration::minutes(5);
        params.not_after = now + time::Duration::days(validity_days);

        let serial = random_serial_number();
        let serial_hex = hex::encode(serial.to_bytes()).to_ascii_lowercase();
        params.serial_number = Some(serial);

        let leaf_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| AegisError::CaProvider(format!("Leaf keygen failed: {}", e)))?;
        let leaf_cert = params
            .signed_by(&leaf_kp, &ca_rcgen, &ca_kp)
            .map_err(|e| AegisError::CaProvider(format!("Leaf cert sign failed: {}", e)))?;

        let not_before = (Utc::now() - ChronoDuration::minutes(5)).to_rfc3339();
        let not_after = (Utc::now() + ChronoDuration::days(validity_days)).to_rfc3339();

        Ok(IssuedCertBundle {
            serial_hex,
            role: req.role,
            common_name: req.common_name.clone(),
            cert_pem: leaf_cert.pem(),
            key_pem: leaf_kp.serialize_pem(),
            ca_cert_pem: self.ca_cert_pem.clone(),
            not_before,
            not_after,
        })
    }

    fn verify_client_cert(&self, cert_der: &[u8]) -> AegisResult<VerifiedClientIdentity> {
        let (ca_der, _, _) = parse_x509_cert_pem(&self.ca_cert_pem)?;
        let (_, ca_x509) = X509Certificate::from_der(&ca_der)
            .map_err(|e| AegisError::CaProvider(format!("Invalid CA DER: {}", e)))?;
        let (_, leaf_x509) = X509Certificate::from_der(cert_der)
            .map_err(|e| AegisError::PolicyDenied(format!("Invalid client cert DER: {}", e)))?;

        leaf_x509
            .verify_signature(Some(ca_x509.public_key()))
            .map_err(|e| {
                AegisError::PolicyDenied(format!(
                    "Client certificate signature not trusted by CA: {}",
                    e
                ))
            })?;

        extract_client_identity(cert_der)
    }

    async fn check_revocation(&self, serial_hex: &str) -> AegisResult<RevocationStatus> {
        Ok(self.revocation_store.check(serial_hex))
    }

    async fn revoke_cert(&self, serial_hex: &str, reason: &str) -> AegisResult<RevocationRecord> {
        let rec = self.revocation_store.revoke(serial_hex, reason)?;
        let (ca_rcgen, ca_kp) = reconstruct_rcgen_ca(&self.ca_cert_pem, &self.ca_key_pem)?;
        let _ = self.revocation_store.write_signed_crl(&ca_rcgen, &ca_kp)?;
        Ok(rec)
    }

    async fn crl_pem(&self) -> AegisResult<String> {
        if self.revocation_store.crl_path().exists() {
            return Ok(std::fs::read_to_string(self.revocation_store.crl_path())?);
        }
        let (ca_rcgen, ca_kp) = reconstruct_rcgen_ca(&self.ca_cert_pem, &self.ca_key_pem)?;
        self.revocation_store.write_signed_crl(&ca_rcgen, &ca_kp)
    }
}

// =============================================================================
// 2. Custom PEM Root / Intermediate Chain Provider
// =============================================================================

pub struct CustomPemChainCaProvider {
    root_cert_pem: String,
    intermediate_cert_pem: Option<String>,
    signing_key_pem: Zeroizing<String>,
    server_cert_pem: String,
    server_key_pem: Zeroizing<String>,
    key_id: String,
    revocation_store: Arc<RevocationStore>,
}

impl CustomPemChainCaProvider {
    pub fn load(
        cfg: &CaProviderConfig,
        revocation_store: Arc<RevocationStore>,
    ) -> AegisResult<Self> {
        let root_path = cfg.root_cert_path.as_ref().unwrap_or(&cfg.ca_cert_path);
        let key_path = cfg.signing_key_path.as_ref().unwrap_or(&cfg.ca_key_path);

        let root_cert_pem = std::fs::read_to_string(root_path).map_err(|e| {
            AegisError::Config(format!(
                "Failed to read custom root PEM {}: {}",
                root_path.display(),
                e
            ))
        })?;
        let intermediate_cert_pem = match &cfg.intermediate_cert_path {
            Some(p) if p.exists() => Some(std::fs::read_to_string(p)?),
            _ => None,
        };
        let signing_key_pem = Zeroizing::new(std::fs::read_to_string(key_path).map_err(|e| {
            AegisError::Config(format!(
                "Failed to read custom signing key PEM {}: {}",
                key_path.display(),
                e
            ))
        })?);

        let active_cert_pem = intermediate_cert_pem.as_deref().unwrap_or(&root_cert_pem);
        let (_, _, fp) = parse_x509_cert_pem(active_cert_pem)?;
        let key_id = format!("custom-pem:{}", &fp[..16]);

        let (server_cert_pem, server_key_pem) =
            if cfg.server_cert_path.exists() && cfg.server_key_path.exists() {
                (
                    std::fs::read_to_string(&cfg.server_cert_path)?,
                    Zeroizing::new(std::fs::read_to_string(&cfg.server_key_path)?),
                )
            } else {
                let (ca_rcgen, ca_kp) = reconstruct_rcgen_ca(active_cert_pem, &signing_key_pem)?;
                generate_server_tls_cert(&ca_rcgen, &ca_kp)?
            };

        Ok(Self {
            root_cert_pem,
            intermediate_cert_pem,
            signing_key_pem,
            server_cert_pem,
            server_key_pem,
            key_id,
            revocation_store,
        })
    }

    fn active_signing_cert_pem(&self) -> &str {
        self.intermediate_cert_pem
            .as_deref()
            .unwrap_or(&self.root_cert_pem)
    }
}

#[async_trait]
impl CaProvider for CustomPemChainCaProvider {
    fn provider_name(&self) -> &'static str {
        "custom_pem"
    }

    fn key_id(&self) -> String {
        self.key_id.clone()
    }

    async fn public_cert_pem(&self) -> AegisResult<String> {
        Ok(self.active_signing_cert_pem().to_string())
    }

    async fn server_tls_material(&self) -> AegisResult<(String, String)> {
        Ok((
            self.server_cert_pem.clone(),
            self.server_key_pem.to_string(),
        ))
    }

    async fn wrap_dek(&self, dek: &[u8; 32], aad: &[u8]) -> AegisResult<WrappedDek> {
        wrap_dek_with_cert_pem(self.active_signing_cert_pem(), &self.key_id, dek, aad)
    }

    async fn unwrap_dek(&self, wrapped: &WrappedDek, aad: &[u8]) -> AegisResult<Zeroizing<[u8; 32]>> {
        unwrap_dek_with_private_key_pem(&self.signing_key_pem, wrapped, aad)
    }

    async fn issue_leaf_cert(&self, req: &CertIssueRequest) -> AegisResult<IssuedCertBundle> {
        let (ca_rcgen, ca_kp) =
            reconstruct_rcgen_ca(self.active_signing_cert_pem(), &self.signing_key_pem)?;
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.key_identifier_method = KeyIdMethod::Sha256;
        params
            .distinguished_name
            .push(DnType::CommonName, &req.common_name);
        params
            .distinguished_name
            .push(DnType::OrganizationalUnitName, format!("role={}", req.role));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.subject_alt_names = vec![SanType::URI(
            Ia5String::try_from(req.role.san_uri())
                .map_err(|e| AegisError::CaProvider(format!("Invalid role SAN: {}", e)))?,
        )];
        let now = OffsetDateTime::now_utc();
        let validity_days = req.validity_days.max(1) as i64;
        params.not_before = now - time::Duration::minutes(5);
        params.not_after = now + time::Duration::days(validity_days);
        let serial = random_serial_number();
        let serial_hex = hex::encode(serial.to_bytes()).to_ascii_lowercase();
        params.serial_number = Some(serial);

        let leaf_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| AegisError::CaProvider(format!("Leaf keygen failed: {}", e)))?;
        let leaf_cert = params
            .signed_by(&leaf_kp, &ca_rcgen, &ca_kp)
            .map_err(|e| AegisError::CaProvider(format!("Custom PEM chain sign failed: {}", e)))?;

        Ok(IssuedCertBundle {
            serial_hex,
            role: req.role,
            common_name: req.common_name.clone(),
            cert_pem: leaf_cert.pem(),
            key_pem: leaf_kp.serialize_pem(),
            ca_cert_pem: self.root_cert_pem.clone(),
            not_before: (Utc::now() - ChronoDuration::minutes(5)).to_rfc3339(),
            not_after: (Utc::now() + ChronoDuration::days(validity_days)).to_rfc3339(),
        })
    }

    fn verify_client_cert(&self, cert_der: &[u8]) -> AegisResult<VerifiedClientIdentity> {
        let (_, leaf_x509) = X509Certificate::from_der(cert_der)
            .map_err(|e| AegisError::PolicyDenied(format!("Invalid client cert DER: {}", e)))?;
        let (root_der, _, _) = parse_x509_cert_pem(&self.root_cert_pem)?;
        let (_, root_x509) = X509Certificate::from_der(&root_der)
            .map_err(|e| AegisError::CaProvider(format!("Invalid root PEM: {}", e)))?;

        if let Some(inter_pem) = &self.intermediate_cert_pem {
            let (inter_der, _, _) = parse_x509_cert_pem(inter_pem)?;
            let (_, inter_x509) = X509Certificate::from_der(&inter_der)
                .map_err(|e| AegisError::CaProvider(format!("Invalid intermediate PEM: {}", e)))?;
            inter_x509
                .verify_signature(Some(root_x509.public_key()))
                .map_err(|e| {
                    AegisError::CaProvider(format!(
                        "Intermediate CA cert not signed by root CA: {}",
                        e
                    ))
                })?;
            leaf_x509
                .verify_signature(Some(inter_x509.public_key()))
                .map_err(|e| {
                    AegisError::PolicyDenied(format!(
                        "Client cert not signed by intermediate CA: {}",
                        e
                    ))
                })?;
        } else {
            leaf_x509
                .verify_signature(Some(root_x509.public_key()))
                .map_err(|e| {
                    AegisError::PolicyDenied(format!("Client cert not signed by root CA: {}", e))
                })?;
        }

        extract_client_identity(cert_der)
    }

    async fn check_revocation(&self, serial_hex: &str) -> AegisResult<RevocationStatus> {
        Ok(self.revocation_store.check(serial_hex))
    }

    async fn revoke_cert(&self, serial_hex: &str, reason: &str) -> AegisResult<RevocationRecord> {
        let rec = self.revocation_store.revoke(serial_hex, reason)?;
        let (ca_rcgen, ca_kp) =
            reconstruct_rcgen_ca(self.active_signing_cert_pem(), &self.signing_key_pem)?;
        let _ = self.revocation_store.write_signed_crl(&ca_rcgen, &ca_kp)?;
        Ok(rec)
    }

    async fn crl_pem(&self) -> AegisResult<String> {
        let (ca_rcgen, ca_kp) =
            reconstruct_rcgen_ca(self.active_signing_cert_pem(), &self.signing_key_pem)?;
        self.revocation_store.write_signed_crl(&ca_rcgen, &ca_kp)
    }
}

// =============================================================================
// 3. HashiCorp Vault Transit + PKI Secrets Engine Provider
// =============================================================================

pub struct VaultTransitPkiProvider {
    vault_addr: String,
    token: Zeroizing<String>,
    transit_mount: String,
    transit_key: String,
    pki_mount: String,
    pki_role: String,
    fallback_ca_cert_pem: Option<String>,
    server_cert_pem: Option<String>,
    server_key_pem: Option<Zeroizing<String>>,
    http: reqwest::Client,
    revocation_store: Arc<RevocationStore>,
}

impl VaultTransitPkiProvider {
    pub fn from_config(
        cfg: &CaProviderConfig,
        revocation_store: Arc<RevocationStore>,
    ) -> AegisResult<Self> {
        let vault_addr = cfg
            .vault_addr
            .clone()
            .ok_or_else(|| AegisError::Config("vault_addr required for backend='vault'".into()))?
            .trim_end_matches('/')
            .to_string();
        let token_env = cfg
            .vault_token_env
            .clone()
            .unwrap_or_else(|| "VAULT_TOKEN".to_string());
        let token = Zeroizing::new(std::env::var(&token_env).unwrap_or_default());
        let transit_mount = cfg
            .vault_transit_mount
            .clone()
            .unwrap_or_else(|| "transit".to_string());
        let transit_key = cfg
            .vault_transit_key
            .clone()
            .unwrap_or_else(|| "aegis-master-kek".to_string());
        let pki_mount = cfg
            .vault_pki_mount
            .clone()
            .unwrap_or_else(|| "pki".to_string());
        let pki_role = cfg
            .vault_pki_role
            .clone()
            .unwrap_or_else(|| "aegis-workload".to_string());

        let fallback_ca_cert_pem = cfg
            .ca_cert_path
            .exists()
            .then(|| std::fs::read_to_string(&cfg.ca_cert_path).ok())
            .flatten();
        let server_cert_pem = cfg
            .server_cert_path
            .exists()
            .then(|| std::fs::read_to_string(&cfg.server_cert_path).ok())
            .flatten();
        let server_key_pem = cfg
            .server_key_path
            .exists()
            .then(|| std::fs::read_to_string(&cfg.server_key_path).ok())
            .flatten()
            .map(Zeroizing::new);

        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .map_err(|e| AegisError::CaProvider(format!("Vault HTTP client init failed: {}", e)))?;

        Ok(Self {
            vault_addr,
            token,
            transit_mount,
            transit_key,
            pki_mount,
            pki_role,
            fallback_ca_cert_pem,
            server_cert_pem,
            server_key_pem,
            http,
            revocation_store,
        })
    }

    fn require_token(&self) -> AegisResult<&str> {
        if self.token.is_empty() {
            return Err(AegisError::CaProvider(
                "Vault token environment variable is empty; set VAULT_TOKEN".into(),
            ));
        }
        Ok(self.token.as_str())
    }
}

#[async_trait]
impl CaProvider for VaultTransitPkiProvider {
    fn provider_name(&self) -> &'static str {
        "vault"
    }

    fn key_id(&self) -> String {
        format!("vault://{}/{}", self.transit_mount, self.transit_key)
    }

    async fn public_cert_pem(&self) -> AegisResult<String> {
        let url = format!("{}/v1/{}/cert/ca", self.vault_addr, self.pki_mount);
        if let Ok(resp) = self.http.get(&url).send().await {
            if resp.status().is_success() {
                if let Ok(json) = resp.json::<serde_json::Value>().await {
                    if let Some(cert) = json["data"]["certificate"].as_str() {
                        return Ok(cert.to_string());
                    }
                }
            }
        }
        self.fallback_ca_cert_pem.clone().ok_or_else(|| {
            AegisError::CaProvider(format!(
                "Failed to fetch CA certificate from Vault PKI endpoint {}",
                url
            ))
        })
    }

    async fn server_tls_material(&self) -> AegisResult<(String, String)> {
        match (&self.server_cert_pem, &self.server_key_pem) {
            (Some(c), Some(k)) => Ok((c.clone(), k.to_string())),
            _ => Err(AegisError::Config(
                "Configure server_cert_path and server_key_path for Vault-backed CA server TLS"
                    .into(),
            )),
        }
    }

    async fn wrap_dek(&self, dek: &[u8; 32], aad: &[u8]) -> AegisResult<WrappedDek> {
        let token = self.require_token()?;
        let url = format!(
            "{}/v1/{}/encrypt/{}",
            self.vault_addr, self.transit_mount, self.transit_key
        );
        let body = serde_json::json!({
            "plaintext": B64.encode(dek),
            "context": B64.encode(aad),
        });
        let resp = self
            .http
            .post(&url)
            .header("X-Vault-Token", token)
            .json(&body)
            .send()
            .await
            .map_err(|e| AegisError::CaProvider(format!("Vault transit encrypt failed: {}", e)))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(AegisError::CaProvider(format!(
                "Vault transit encrypt returned {}: {}",
                status, text
            )));
        }
        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| AegisError::CaProvider(format!("Vault JSON decode error: {}", e)))?;
        let ciphertext = json["data"]["ciphertext"].as_str().ok_or_else(|| {
            AegisError::CaProvider("Vault transit response missing data.ciphertext".into())
        })?;
        Ok(WrappedDek {
            scheme: SCHEME_VAULT_TRANSIT.to_string(),
            key_id: self.key_id(),
            ephemeral_pubkey_b64: None,
            nonce_b64: None,
            wrapped_key_b64: ciphertext.to_string(),
        })
    }

    async fn unwrap_dek(&self, wrapped: &WrappedDek, aad: &[u8]) -> AegisResult<Zeroizing<[u8; 32]>> {
        let token = self.require_token()?;
        let url = format!(
            "{}/v1/{}/decrypt/{}",
            self.vault_addr, self.transit_mount, self.transit_key
        );
        let body = serde_json::json!({
            "ciphertext": wrapped.wrapped_key_b64,
            "context": B64.encode(aad),
        });
        let resp = self
            .http
            .post(&url)
            .header("X-Vault-Token", token)
            .json(&body)
            .send()
            .await
            .map_err(|e| AegisError::CaProvider(format!("Vault transit decrypt failed: {}", e)))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(AegisError::CaProvider(format!(
                "Vault transit decrypt returned {}: {}",
                status, text
            )));
        }
        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| AegisError::CaProvider(format!("Vault JSON decode error: {}", e)))?;
        let pt_b64 = json["data"]["plaintext"].as_str().ok_or_else(|| {
            AegisError::CaProvider("Vault decrypt response missing data.plaintext".into())
        })?;
        let pt_bytes = Zeroizing::new(
            B64.decode(pt_b64)
                .map_err(|e| AegisError::CaProvider(format!("Invalid Vault plaintext b64: {}", e)))?,
        );
        if pt_bytes.len() != 32 {
            return Err(AegisError::CaProvider(
                "Vault decrypted DEK is not 32 bytes".into(),
            ));
        }
        let mut dek = Zeroizing::new([0u8; 32]);
        dek.copy_from_slice(&pt_bytes);
        Ok(dek)
    }

    async fn issue_leaf_cert(&self, req: &CertIssueRequest) -> AegisResult<IssuedCertBundle> {
        let token = self.require_token()?;
        let url = format!(
            "{}/v1/{}/issue/{}",
            self.vault_addr, self.pki_mount, self.pki_role
        );
        let body = serde_json::json!({
            "common_name": req.common_name,
            "uri_sans": req.role.san_uri(),
            "ttl": format!("{}h", req.validity_days.max(1) * 24),
        });
        let resp = self
            .http
            .post(&url)
            .header("X-Vault-Token", token)
            .json(&body)
            .send()
            .await
            .map_err(|e| AegisError::CaProvider(format!("Vault PKI issue failed: {}", e)))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(AegisError::CaProvider(format!(
                "Vault PKI issue returned {}: {}",
                status, text
            )));
        }
        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| AegisError::CaProvider(format!("Vault PKI JSON decode error: {}", e)))?;
        let data = &json["data"];
        let cert_pem = data["certificate"]
            .as_str()
            .ok_or_else(|| AegisError::CaProvider("Missing certificate in Vault PKI output".into()))?
            .to_string();
        let key_pem = data["private_key"]
            .as_str()
            .ok_or_else(|| AegisError::CaProvider("Missing private_key in Vault PKI output".into()))?
            .to_string();
        let ca_cert_pem = data["issuing_ca"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let serial_hex = normalize_serial_hex(data["serial_number"].as_str().unwrap_or_default());

        Ok(IssuedCertBundle {
            serial_hex,
            role: req.role,
            common_name: req.common_name.clone(),
            cert_pem,
            key_pem,
            ca_cert_pem,
            not_before: Utc::now().to_rfc3339(),
            not_after: (Utc::now() + ChronoDuration::days(req.validity_days as i64)).to_rfc3339(),
        })
    }

    fn verify_client_cert(&self, cert_der: &[u8]) -> AegisResult<VerifiedClientIdentity> {
        if let Some(ca_pem) = &self.fallback_ca_cert_pem {
            let (ca_der, _, _) = parse_x509_cert_pem(ca_pem)?;
            let (_, ca_x509) = X509Certificate::from_der(&ca_der)
                .map_err(|e| AegisError::CaProvider(format!("Invalid Vault CA PEM: {}", e)))?;
            let (_, leaf_x509) = X509Certificate::from_der(cert_der)
                .map_err(|e| AegisError::PolicyDenied(format!("Invalid client cert DER: {}", e)))?;
            leaf_x509
                .verify_signature(Some(ca_x509.public_key()))
                .map_err(|e| {
                    AegisError::PolicyDenied(format!("Client cert not signed by Vault CA: {}", e))
                })?;
        }
        extract_client_identity(cert_der)
    }

    async fn check_revocation(&self, serial_hex: &str) -> AegisResult<RevocationStatus> {
        Ok(self.revocation_store.check(serial_hex))
    }

    async fn revoke_cert(&self, serial_hex: &str, reason: &str) -> AegisResult<RevocationRecord> {
        let token = self.require_token()?;
        let url = format!("{}/v1/{}/revoke", self.vault_addr, self.pki_mount);
        let _ = self
            .http
            .post(&url)
            .header("X-Vault-Token", token)
            .json(&serde_json::json!({ "serial_number": serial_hex }))
            .send()
            .await;
        self.revocation_store.revoke(serial_hex, reason)
    }

    async fn crl_pem(&self) -> AegisResult<String> {
        let url = format!("{}/v1/{}/crl/pem", self.vault_addr, self.pki_mount);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| AegisError::CaProvider(format!("Vault CRL fetch failed: {}", e)))?;
        resp.text()
            .await
            .map_err(|e| AegisError::CaProvider(format!("Vault CRL read failed: {}", e)))
    }
}

// =============================================================================
// 4. AWS KMS Provider (SigV4 HTTP API: Encrypt / Decrypt / ReEncrypt)
// =============================================================================

pub struct AwsKmsProvider {
    region: String,
    key_id: String,
    endpoint: String,
    access_key_id: String,
    secret_access_key: Zeroizing<String>,
    session_token: Option<Zeroizing<String>>,
    ca_cert_pem: Option<String>,
    server_cert_pem: Option<String>,
    server_key_pem: Option<Zeroizing<String>>,
    http: reqwest::Client,
    revocation_store: Arc<RevocationStore>,
}

impl AwsKmsProvider {
    pub fn from_config(
        cfg: &CaProviderConfig,
        revocation_store: Arc<RevocationStore>,
    ) -> AegisResult<Self> {
        let region = cfg
            .aws_region
            .clone()
            .unwrap_or_else(|| "us-east-1".to_string());
        let key_id = cfg
            .aws_kms_key_id
            .clone()
            .ok_or_else(|| AegisError::Config("aws_kms_key_id required for backend='aws_kms'".into()))?;
        let endpoint = cfg
            .aws_kms_endpoint
            .clone()
            .unwrap_or_else(|| format!("https://kms.{}.amazonaws.com", region));
        let access_key_id = std::env::var("AWS_ACCESS_KEY_ID").unwrap_or_default();
        let secret_access_key =
            Zeroizing::new(std::env::var("AWS_SECRET_ACCESS_KEY").unwrap_or_default());
        let session_token = std::env::var("AWS_SESSION_TOKEN").ok().map(Zeroizing::new);

        let ca_cert_pem = cfg
            .ca_cert_path
            .exists()
            .then(|| std::fs::read_to_string(&cfg.ca_cert_path).ok())
            .flatten();
        let server_cert_pem = cfg
            .server_cert_path
            .exists()
            .then(|| std::fs::read_to_string(&cfg.server_cert_path).ok())
            .flatten();
        let server_key_pem = cfg
            .server_key_path
            .exists()
            .then(|| std::fs::read_to_string(&cfg.server_key_path).ok())
            .flatten()
            .map(Zeroizing::new);

        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .map_err(|e| AegisError::CaProvider(format!("AWS KMS HTTP client init failed: {}", e)))?;

        Ok(Self {
            region,
            key_id,
            endpoint,
            access_key_id,
            secret_access_key,
            session_token,
            ca_cert_pem,
            server_cert_pem,
            server_key_pem,
            http,
            revocation_store,
        })
    }

    async fn kms_rpc(&self, target: &str, payload_json: &str) -> AegisResult<serde_json::Value> {
        if self.access_key_id.is_empty() || self.secret_access_key.is_empty() {
            return Err(AegisError::CaProvider(
                "AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must be set for AWS KMS backend"
                    .into(),
            ));
        }

        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let host = self
            .endpoint
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("kms.us-east-1.amazonaws.com");

        let payload_hash = sha256_hex(payload_json.as_bytes());
        let content_type = "application/x-amz-json-1.1";
        let canonical_headers = format!(
            "content-type:{}\nhost:{}\nx-amz-date:{}\nx-amz-target:{}\n",
            content_type, host, amz_date, target
        );
        let signed_headers = "content-type;host;x-amz-date;x-amz-target";
        let canonical_request = format!(
            "POST\n/\n\n{}\n{}\n{}",
            canonical_headers, signed_headers, payload_hash
        );
        let credential_scope = format!("{}/{}/kms/aws4_request", date_stamp, self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            amz_date,
            credential_scope,
            sha256_hex(canonical_request.as_bytes())
        );

        let k_date = hmac_sha256(
            format!("AWS4{}", self.secret_access_key.as_str()).as_bytes(),
            date_stamp.as_bytes(),
        );
        let k_region = hmac_sha256(&k_date, self.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"kms");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

        let auth_header = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            self.access_key_id, credential_scope, signed_headers, signature
        );

        let mut req = self
            .http
            .post(&self.endpoint)
            .header("Content-Type", content_type)
            .header("Host", host)
            .header("X-Amz-Date", &amz_date)
            .header("X-Amz-Target", target)
            .header("Authorization", auth_header)
            .body(payload_json.to_string());

        if let Some(tok) = &self.session_token {
            req = req.header("X-Amz-Security-Token", tok.as_str());
        }

        let resp = req
            .send()
            .await
            .map_err(|e| AegisError::CaProvider(format!("AWS KMS {} failed: {}", target, e)))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(AegisError::CaProvider(format!(
                "AWS KMS {} returned {}: {}",
                target, status, text
            )));
        }
        resp.json()
            .await
            .map_err(|e| AegisError::CaProvider(format!("AWS KMS JSON decode error: {}", e)))
    }
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key accepts any length");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

#[async_trait]
impl CaProvider for AwsKmsProvider {
    fn provider_name(&self) -> &'static str {
        "aws_kms"
    }

    fn key_id(&self) -> String {
        self.key_id.clone()
    }

    async fn public_cert_pem(&self) -> AegisResult<String> {
        self.ca_cert_pem.clone().ok_or_else(|| {
            AegisError::Config(
                "AWS KMS provider requires ca_cert_path pointing to your X.509 mTLS CA certificate"
                    .into(),
            )
        })
    }

    async fn server_tls_material(&self) -> AegisResult<(String, String)> {
        match (&self.server_cert_pem, &self.server_key_pem) {
            (Some(c), Some(k)) => Ok((c.clone(), k.to_string())),
            _ => Err(AegisError::Config(
                "Configure server_cert_path and server_key_path for AWS KMS CA server TLS".into(),
            )),
        }
    }

    async fn wrap_dek(&self, dek: &[u8; 32], aad: &[u8]) -> AegisResult<WrappedDek> {
        let payload = serde_json::json!({
            "KeyId": self.key_id,
            "Plaintext": B64.encode(dek),
            "EncryptionContext": {
                "aegis_aad_sha256": sha256_hex(aad)
            }
        });
        let resp = self
            .kms_rpc("TrentService.Encrypt", &payload.to_string())
            .await?;
        let ct = resp["CiphertextBlob"].as_str().ok_or_else(|| {
            AegisError::CaProvider("AWS KMS Encrypt response missing CiphertextBlob".into())
        })?;
        Ok(WrappedDek {
            scheme: SCHEME_AWS_KMS.to_string(),
            key_id: self.key_id.clone(),
            ephemeral_pubkey_b64: None,
            nonce_b64: None,
            wrapped_key_b64: ct.to_string(),
        })
    }

    async fn unwrap_dek(&self, wrapped: &WrappedDek, aad: &[u8]) -> AegisResult<Zeroizing<[u8; 32]>> {
        let payload = serde_json::json!({
            "CiphertextBlob": wrapped.wrapped_key_b64,
            "KeyId": self.key_id,
            "EncryptionContext": {
                "aegis_aad_sha256": sha256_hex(aad)
            }
        });
        let resp = self
            .kms_rpc("TrentService.Decrypt", &payload.to_string())
            .await?;
        let pt_b64 = resp["Plaintext"].as_str().ok_or_else(|| {
            AegisError::CaProvider("AWS KMS Decrypt response missing Plaintext".into())
        })?;
        let pt = Zeroizing::new(
            B64.decode(pt_b64)
                .map_err(|e| AegisError::CaProvider(format!("Invalid KMS plaintext b64: {}", e)))?,
        );
        if pt.len() != 32 {
            return Err(AegisError::CaProvider("AWS KMS decrypted DEK is not 32 bytes".into()));
        }
        let mut dek = Zeroizing::new([0u8; 32]);
        dek.copy_from_slice(&pt);
        Ok(dek)
    }

    async fn issue_leaf_cert(&self, _req: &CertIssueRequest) -> AegisResult<IssuedCertBundle> {
        Err(AegisError::CaProvider(
            "AWS KMS handles DEK envelope operations; pair with AWS Private CA or custom_pem for X.509 leaf issuance".into(),
        ))
    }

    fn verify_client_cert(&self, cert_der: &[u8]) -> AegisResult<VerifiedClientIdentity> {
        if let Some(ca_pem) = &self.ca_cert_pem {
            let (ca_der, _, _) = parse_x509_cert_pem(ca_pem)?;
            let (_, ca_x509) = X509Certificate::from_der(&ca_der)
                .map_err(|e| AegisError::CaProvider(format!("Invalid CA PEM: {}", e)))?;
            let (_, leaf_x509) = X509Certificate::from_der(cert_der)
                .map_err(|e| AegisError::PolicyDenied(format!("Invalid client cert DER: {}", e)))?;
            leaf_x509
                .verify_signature(Some(ca_x509.public_key()))
                .map_err(|e| {
                    AegisError::PolicyDenied(format!("Client cert signature rejected: {}", e))
                })?;
        }
        extract_client_identity(cert_der)
    }

    async fn check_revocation(&self, serial_hex: &str) -> AegisResult<RevocationStatus> {
        Ok(self.revocation_store.check(serial_hex))
    }

    async fn revoke_cert(&self, serial_hex: &str, reason: &str) -> AegisResult<RevocationRecord> {
        self.revocation_store.revoke(serial_hex, reason)
    }

    async fn crl_pem(&self) -> AegisResult<String> {
        if self.revocation_store.crl_path().exists() {
            Ok(std::fs::read_to_string(self.revocation_store.crl_path())?)
        } else {
            Ok(String::new())
        }
    }
}

/// Instantiates the configured `CaProvider` dynamically from `aegis.policy.toml`.
pub fn build_ca_provider(
    cfg: &CaProviderConfig,
    crl_path: &Path,
    revoked_db_path: &Path,
) -> AegisResult<Arc<dyn CaProvider>> {
    let revocation_store = Arc::new(RevocationStore::load_or_init(
        revoked_db_path.to_path_buf(),
        crl_path.to_path_buf(),
    )?);

    match cfg.backend.trim().to_ascii_lowercase().as_str() {
        "builtin" => Ok(Arc::new(BuiltinX509CaProvider::init_or_load(
            cfg,
            revocation_store,
        )?)),
        "custom_pem" => Ok(Arc::new(CustomPemChainCaProvider::load(
            cfg,
            revocation_store,
        )?)),
        "vault" => Ok(Arc::new(VaultTransitPkiProvider::from_config(
            cfg,
            revocation_store,
        )?)),
        "aws_kms" => Ok(Arc::new(AwsKmsProvider::from_config(
            cfg,
            revocation_store,
        )?)),
        other => Err(AegisError::Config(format!(
            "Unsupported ca_provider.backend '{}'. Supported: builtin, custom_pem, vault, aws_kms",
            other
        ))),
    }
}
