use std::collections::HashMap;
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{Path as AxumPath, State};
use axum::http::{Extensions, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{Duration as ChronoDuration, Utc};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use rand::rngs::OsRng;
use rand::RngCore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::RootCertStore;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::bundle::{parse_x509_cert_pem, CrownJewelVault, WrappedDek};
use crate::ca_provider::{CaProvider, RevocationRecord, RevocationStatus};
use crate::enclave::{AuditorEnclaveMergeItem, CrownJewelEnclave, EnclaveExecResult, WireWasmVal};
use crate::policy::{AegisPolicyFile, EnvironmentAttestation, PolicyEngine, RequestScope};
use crate::tee_attestation::{seal_dek_to_tee_pubkey, TeeAttestationQuote};
use crate::{AegisError, AegisResult};

/// Peer X.509 DER certificate captured directly from the verified rustls mTLS handshake.
#[derive(Clone)]
pub struct PeerClientCertDer(pub Vec<u8>);

#[derive(Clone)]
pub struct CaServerState {
    pub ca_provider: Arc<dyn CaProvider>,
    pub policy_engine: Arc<PolicyEngine>,
    pub enclave: Arc<CrownJewelEnclave>,
    pub require_mtls: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub provider: String,
    pub key_id: String,
    pub ca_fingerprint_sha256: String,
    pub require_mtls: bool,
    pub lease_ttl_seconds: u64,
    pub tee_sealing_supported: bool,
    pub polymorph_enabled: bool,
    pub enclave_ready: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OcspResponse {
    pub serial_hex: String,
    pub status: RevocationStatus,
    pub checked_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LeaseRequest {
    pub attestation: EnvironmentAttestation,
    /// Optional (or policy-mandatory) signed TEE attestation quote for ephemeral DEK sealing.
    #[serde(default)]
    pub tee_quote: Option<TeeAttestationQuote>,
    /// `"manifest"` | `"function"` | `"edge"`
    pub lease_kind: String,
    pub target_id: String,
    pub wrapped_dek: WrappedDek,
    pub aad_b64: String,
    /// Optional paired Layer-3 signature DEK when requesting a single-function JIT lease.
    pub signature_id: Option<String>,
    pub signature_wrapped_dek: Option<WrappedDek>,
    pub signature_aad_b64: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LeaseResponse {
    pub lease_id: String,
    pub lease_kind: String,
    pub target_id: String,
    /// Plaintext DEK base64 (ONLY populated if client did not provide a TEE quote and policy allows it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dek_b64: Option<String>,
    /// Ephemerally sealed DEK encrypted under client's verified TEE P-256 public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_dek: Option<WrappedDek>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_dek_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_signature_dek: Option<WrappedDek>,
    /// Fresh 32-byte per-lease polymorphic mutation seed (base64).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub polymorph_seed_b64: Option<String>,
    pub tee_sealed: bool,
    pub issued_at: String,
    pub expires_at: String,
    pub ttl_seconds: u64,
    pub remaining_unwraps_in_window: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EnclaveExecRequest {
    pub attestation: EnvironmentAttestation,
    #[serde(default)]
    pub tee_quote: Option<TeeAttestationQuote>,
    pub bundle_id: String,
    pub opaque_fn_id: String,
    pub args: Vec<WireWasmVal>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EnclaveRegisterResponse {
    pub bundle_id: String,
    pub registered_crown_jewels: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappedDekItem {
    pub label: String,
    pub wrapped_dek: WrappedDek,
    pub aad_b64: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuditTopologyRequest {
    pub attestation: EnvironmentAttestation,
    pub bundle_id: String,
    pub items: Vec<WrappedDekItem>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuditTopologyResponse {
    pub audit_session_id: String,
    pub auditor_cn: String,
    pub auditor_serial: String,
    pub bundle_id: String,
    pub issued_at: String,
    pub unwrapped_deks: HashMap<String, String>,
    /// Crown-Jewel enclave entries merged exclusively for authorized `role=auditor` recovery.
    #[serde(default)]
    pub enclave_crown_jewels: Vec<AuditorEnclaveMergeItem>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RewrapRequest {
    pub bundle_id: String,
    pub new_ca_cert_pem: String,
    pub items: Vec<WrappedDekItem>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RewrapResponse {
    pub bundle_id: String,
    pub new_ca_key_id: String,
    pub new_ca_cert_fingerprint_sha256: String,
    pub rewrapped_items: Vec<(String, WrappedDek)>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RevokeRequest {
    pub serial_hex: String,
    pub reason: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RevokeResponse {
    pub revoked: RevocationRecord,
    pub crl_updated: bool,
}

#[derive(Debug, Serialize)]
struct ApiErrorBody {
    error_code: String,
    message: String,
}

fn error_response(err: AegisError) -> Response {
    let (status, code) = match &err {
        AegisError::CertRevoked(_) => (StatusCode::FORBIDDEN, "CERT_REVOKED"),
        AegisError::ScopeViolation(_) => (StatusCode::FORBIDDEN, "SCOPE_VIOLATION"),
        AegisError::CrownJewelViolation(_) => (StatusCode::FORBIDDEN, "CROWN_JEWEL_ENCLAVE_ONLY"),
        AegisError::PolicyDenied(_) => (StatusCode::FORBIDDEN, "POLICY_DENIED"),
        AegisError::RateLimited(_) => (StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED"),
        AegisError::Crypto(_) => (StatusCode::BAD_REQUEST, "CRYPTO_ERROR"),
        AegisError::Enclave(_) => (StatusCode::INTERNAL_SERVER_ERROR, "ENCLAVE_ERROR"),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "CA_ERROR"),
    };
    let body = ApiErrorBody {
        error_code: code.to_string(),
        message: err.to_string(),
    };
    (status, Json(body)).into_response()
}

fn require_peer_cert(extensions: &Extensions) -> Result<&PeerClientCertDer, Response> {
    extensions.get::<PeerClientCertDer>().ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(ApiErrorBody {
                error_code: "MTLS_CERT_REQUIRED".to_string(),
                message: "Valid CA-signed X.509 mTLS client certificate is required".to_string(),
            }),
        )
            .into_response()
    })
}

async fn handle_health(State(state): State<CaServerState>) -> Response {
    let ca_pem = match state.ca_provider.public_cert_pem().await {
        Ok(p) => p,
        Err(e) => return error_response(e),
    };
    let fp = parse_x509_cert_pem(&ca_pem)
        .map(|(_, _, fp)| fp)
        .unwrap_or_default();

    Json(HealthResponse {
        status: "ok".to_string(),
        provider: state.ca_provider.provider_name().to_string(),
        key_id: state.ca_provider.key_id(),
        ca_fingerprint_sha256: fp,
        require_mtls: state.require_mtls,
        lease_ttl_seconds: state.policy_engine.rules().lease_ttl_seconds,
        tee_sealing_supported: true,
        polymorph_enabled: state.policy_engine.polymorph_enabled(),
        enclave_ready: true,
    })
    .into_response()
}

async fn handle_ca_cert(State(state): State<CaServerState>) -> Response {
    match state.ca_provider.public_cert_pem().await {
        Ok(pem) => (
            StatusCode::OK,
            [("content-type", "application/x-pem-file")],
            pem,
        )
            .into_response(),
        Err(e) => error_response(e),
    }
}

async fn handle_crl(State(state): State<CaServerState>) -> Response {
    match state.ca_provider.crl_pem().await {
        Ok(pem) => (
            StatusCode::OK,
            [("content-type", "application/pkix-crl")],
            pem,
        )
            .into_response(),
        Err(e) => error_response(e),
    }
}

async fn handle_ocsp(
    State(state): State<CaServerState>,
    AxumPath(serial): AxumPath<String>,
) -> Response {
    match state.ca_provider.check_revocation(&serial).await {
        Ok(status) => Json(OcspResponse {
            serial_hex: serial,
            status,
            checked_at: Utc::now().to_rfc3339(),
        })
        .into_response(),
        Err(e) => error_response(e),
    }
}

async fn handle_lease(
    State(state): State<CaServerState>,
    extensions: Extensions,
    Json(req): Json<LeaseRequest>,
) -> Response {
    let peer = match require_peer_cert(&extensions) {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let identity = match state.ca_provider.verify_client_cert(&peer.0) {
        Ok(id) => id,
        Err(e) => return error_response(e),
    };

    // Hard security boundary: Crown-Jewel Enclave-Only functions may NEVER be leased to clients!
    if req.lease_kind == "function"
        && state
            .enclave
            .is_crown_jewel(&req.attestation.bundle_id, &req.target_id)
    {
        let msg = format!(
            "Function '{}' is a Crown-Jewel Enclave-Only asset and may NEVER be leased to runtime clients; invoke /v1/enclave/exec instead",
            req.target_id
        );
        state.policy_engine.record_security_alert(
            "DENY_CROWN_JEWEL_EXFIL",
            RequestScope::RuntimeJitLease,
            &identity,
            Some(&req.attestation),
            &msg,
        );
        warn!(
            "BLOCKED CROWN-JEWEL LEASE ATTEMPT cert={} fn={}",
            identity.serial_hex, req.target_id
        );
        return error_response(AegisError::CrownJewelViolation(msg));
    }

    let decision = match state
        .policy_engine
        .evaluate(&identity, RequestScope::RuntimeJitLease, Some(&req.attestation), 1)
        .await
    {
        Ok(d) => d,
        Err(e) => {
            warn!(
                "DENIED /v1/lease for cert={} role={}: {}",
                identity.serial_hex, identity.role, e
            );
            return error_response(e);
        }
    };

    // Verify TEE attestation quote if present (or mandatory per policy).
    let should_tee_seal = match state.policy_engine.evaluate_tee_quote(
        &identity,
        RequestScope::RuntimeJitLease,
        &req.attestation,
        req.tee_quote.as_ref(),
    ) {
        Ok(seal) => seal,
        Err(e) => {
            warn!(
                "DENIED /v1/lease TEE check for cert={}: {}",
                identity.serial_hex, e
            );
            return error_response(e);
        }
    };

    if !matches!(req.lease_kind.as_str(), "manifest" | "function" | "edge") {
        return error_response(AegisError::PolicyDenied(format!(
            "Invalid runtime lease_kind '{}' (must be single-unit: manifest, function, or edge)",
            req.lease_kind
        )));
    }

    let aad = match B64.decode(&req.aad_b64) {
        Ok(a) => a,
        Err(e) => return error_response(AegisError::Crypto(format!("Invalid aad_b64: {}", e))),
    };

    let dek = match state.ca_provider.unwrap_dek(&req.wrapped_dek, &aad).await {
        Ok(d) => d,
        Err(e) => return error_response(e),
    };

    let sig_dek_opt = if let (Some(sig_wrapped), Some(sig_aad_b64)) =
        (&req.signature_wrapped_dek, &req.signature_aad_b64)
    {
        let sig_aad = match B64.decode(sig_aad_b64) {
            Ok(a) => a,
            Err(e) => {
                return error_response(AegisError::Crypto(format!(
                    "Invalid signature_aad_b64: {}",
                    e
                )))
            }
        };
        let sig_dek = match state.ca_provider.unwrap_dek(sig_wrapped, &sig_aad).await {
            Ok(d) => d,
            Err(e) => return error_response(e),
        };
        Some((sig_dek, sig_aad))
    } else {
        None
    };

    let ttl = state.policy_engine.rules().lease_ttl_seconds;
    let now = Utc::now();
    let expires = now + ChronoDuration::seconds(ttl as i64);
    let lease_id = format!("lease_{}", Uuid::new_v4().simple());

    // Seal leased DEKs directly to client's verified ephemeral TEE P-256 public key when TEE quote is present.
    let (dek_b64, sealed_dek, signature_dek_b64, sealed_signature_dek, tee_sealed) =
        if should_tee_seal {
            let tee_pk_b64 = &req
                .tee_quote
                .as_ref()
                .expect("tee_quote present when should_tee_seal=true")
                .ephemeral_sealing_pubkey_sec1_b64;
            let s_dek = match seal_dek_to_tee_pubkey(tee_pk_b64, &lease_id, &dek, &aad) {
                Ok(w) => w,
                Err(e) => return error_response(e),
            };
            let s_sig = match &sig_dek_opt {
                Some((sd, sa)) => match seal_dek_to_tee_pubkey(tee_pk_b64, &lease_id, sd, sa) {
                    Ok(w) => Some(w),
                    Err(e) => return error_response(e),
                },
                None => None,
            };
            (None, Some(s_dek), None, s_sig, true)
        } else {
            let s_b64 = sig_dek_opt.as_ref().map(|(sd, _)| B64.encode(&**sd));
            (Some(B64.encode(&*dek)), None, s_b64, None, false)
        };

    // Issue a fresh 32-byte per-lease polymorphic mutation seed for function leases.
    let polymorph_seed_b64 =
        if req.lease_kind == "function" && state.policy_engine.polymorph_enabled() {
            let mut seed = [0u8; 32];
            OsRng.fill_bytes(&mut seed);
            Some(B64.encode(seed))
        } else {
            None
        };

    info!(
        "GRANTED JIT lease {} (kind={}, target={}, tee_sealed={}, polymorph={}) to CN='{}' role={} rem={}",
        lease_id,
        req.lease_kind,
        req.target_id,
        tee_sealed,
        polymorph_seed_b64.is_some(),
        identity.common_name,
        identity.role,
        decision.remaining_in_minute_window
    );

    Json(LeaseResponse {
        lease_id,
        lease_kind: req.lease_kind,
        target_id: req.target_id,
        dek_b64,
        sealed_dek,
        signature_dek_b64,
        sealed_signature_dek,
        polymorph_seed_b64,
        tee_sealed,
        issued_at: now.to_rfc3339(),
        expires_at: expires.to_rfc3339(),
        ttl_seconds: ttl,
        remaining_unwraps_in_window: decision.remaining_in_minute_window,
    })
    .into_response()
}

async fn handle_enclave_exec(
    State(state): State<CaServerState>,
    extensions: Extensions,
    Json(req): Json<EnclaveExecRequest>,
) -> Response {
    let peer = match require_peer_cert(&extensions) {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let identity = match state.ca_provider.verify_client_cert(&peer.0) {
        Ok(id) => id,
        Err(e) => return error_response(e),
    };

    if let Err(e) = state
        .policy_engine
        .evaluate(
            &identity,
            RequestScope::CrownJewelEnclaveExec,
            Some(&req.attestation),
            1,
        )
        .await
    {
        warn!(
            "DENIED /v1/enclave/exec for cert={} role={}: {}",
            identity.serial_hex, identity.role, e
        );
        return error_response(e);
    }

    if let Err(e) = state.policy_engine.evaluate_tee_quote(
        &identity,
        RequestScope::CrownJewelEnclaveExec,
        &req.attestation,
        req.tee_quote.as_ref(),
    ) {
        warn!(
            "DENIED /v1/enclave/exec TEE check for cert={}: {}",
            identity.serial_hex, e
        );
        return error_response(e);
    }

    match state
        .enclave
        .execute_crown_jewel(
            state.ca_provider.clone(),
            &req.bundle_id,
            &req.opaque_fn_id,
            req.args,
        )
        .await
    {
        Ok(res) => Json::<EnclaveExecResult>(res).into_response(),
        Err(e) => error_response(e),
    }
}

async fn handle_enclave_register(
    State(state): State<CaServerState>,
    extensions: Extensions,
    Json(vault): Json<CrownJewelVault>,
) -> Response {
    let peer = match require_peer_cert(&extensions) {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let identity = match state.ca_provider.verify_client_cert(&peer.0) {
        Ok(id) => id,
        Err(e) => return error_response(e),
    };

    if let Err(e) = state
        .policy_engine
        .evaluate(&identity, RequestScope::EnclaveVaultRegister, None, 0)
        .await
    {
        return error_response(e);
    }

    let bundle_id = vault.bundle_id.clone();
    match state.enclave.register_vault(vault) {
        Ok(count) => {
            info!(
                "REGISTERED Crown-Jewel Enclave Vault bundle={} functions={} by CN='{}'",
                bundle_id, count, identity.common_name
            );
            Json(EnclaveRegisterResponse {
                bundle_id,
                registered_crown_jewels: count,
            })
            .into_response()
        }
        Err(e) => error_response(e),
    }
}

async fn handle_audit_unwrap_topology(
    State(state): State<CaServerState>,
    extensions: Extensions,
    Json(req): Json<AuditTopologyRequest>,
) -> Response {
    let peer = match require_peer_cert(&extensions) {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let identity = match state.ca_provider.verify_client_cert(&peer.0) {
        Ok(id) => id,
        Err(e) => return error_response(e),
    };

    if let Err(e) = state
        .policy_engine
        .evaluate(
            &identity,
            RequestScope::AuditTopologyUnwrap,
            Some(&req.attestation),
            1,
        )
        .await
    {
        warn!(
            "DENIED /v1/audit/unwrap-topology for cert={} role={}: {}",
            identity.serial_hex, identity.role, e
        );
        return error_response(e);
    }

    let mut unwrapped_deks = HashMap::with_capacity(req.items.len());
    for item in &req.items {
        let aad = match B64.decode(&item.aad_b64) {
            Ok(a) => a,
            Err(e) => {
                return error_response(AegisError::Crypto(format!(
                    "Invalid aad_b64 for {}: {}",
                    item.label, e
                )))
            }
        };
        let dek = match state.ca_provider.unwrap_dek(&item.wrapped_dek, &aad).await {
            Ok(d) => d,
            Err(e) => return error_response(e),
        };
        unwrapped_deks.insert(item.label.clone(), B64.encode(&*dek));
    }

    // Merge Crown-Jewel enclave vault entries exclusively for authorized `role=auditor` recovery.
    let enclave_crown_jewels = match state
        .enclave
        .unwrap_for_auditor(&req.bundle_id, state.ca_provider.as_ref())
        .await
    {
        Ok(items) => items,
        Err(e) => return error_response(e),
    };

    let audit_session_id = format!("audit_{}", Uuid::new_v4().simple());
    info!(
        "GRANTED AUDITOR TOPOLOGY UNWRAP session={} bundle={} client_keys={} enclave_crown_jewels={} to CN='{}'",
        audit_session_id,
        req.bundle_id,
        unwrapped_deks.len(),
        enclave_crown_jewels.len(),
        identity.common_name
    );

    Json(AuditTopologyResponse {
        audit_session_id,
        auditor_cn: identity.common_name,
        auditor_serial: identity.serial_hex,
        bundle_id: req.bundle_id,
        issued_at: Utc::now().to_rfc3339(),
        unwrapped_deks,
        enclave_crown_jewels,
    })
    .into_response()
}

async fn handle_rewrap(
    State(state): State<CaServerState>,
    extensions: Extensions,
    Json(req): Json<RewrapRequest>,
) -> Response {
    let peer = match require_peer_cert(&extensions) {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let identity = match state.ca_provider.verify_client_cert(&peer.0) {
        Ok(id) => id,
        Err(e) => return error_response(e),
    };

    if let Err(e) = state
        .policy_engine
        .evaluate(&identity, RequestScope::CaRotation, None, 0)
        .await
    {
        warn!(
            "DENIED /v1/rewrap for cert={} role={}: {}",
            identity.serial_hex, identity.role, e
        );
        return error_response(e);
    }

    let mut entries = Vec::with_capacity(req.items.len());
    for item in &req.items {
        let aad = match B64.decode(&item.aad_b64) {
            Ok(a) => a,
            Err(e) => return error_response(AegisError::Crypto(format!("Invalid aad_b64: {}", e))),
        };
        entries.push((item.label.clone(), item.wrapped_dek.clone(), aad));
    }

    let (new_key_id, new_fp, rewrapped_items) = match state
        .ca_provider
        .rewrap_deks(&entries, &req.new_ca_cert_pem)
        .await
    {
        Ok(r) => r,
        Err(e) => return error_response(e),
    };

    info!(
        "REWRAPPED {} DEK envelopes for bundle={} -> new_ca_fp={} by CN='{}'",
        rewrapped_items.len(),
        req.bundle_id,
        &new_fp[..16],
        identity.common_name
    );

    Json(RewrapResponse {
        bundle_id: req.bundle_id,
        new_ca_key_id: new_key_id,
        new_ca_cert_fingerprint_sha256: new_fp,
        rewrapped_items,
    })
    .into_response()
}

async fn handle_revoke(
    State(state): State<CaServerState>,
    extensions: Extensions,
    Json(req): Json<RevokeRequest>,
) -> Response {
    let peer = match require_peer_cert(&extensions) {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let identity = match state.ca_provider.verify_client_cert(&peer.0) {
        Ok(id) => id,
        Err(e) => return error_response(e),
    };

    if let Err(e) = state
        .policy_engine
        .evaluate(&identity, RequestScope::CertRevocation, None, 0)
        .await
    {
        warn!(
            "DENIED /v1/revoke for cert={} role={}: {}",
            identity.serial_hex, identity.role, e
        );
        return error_response(e);
    }

    match state
        .ca_provider
        .revoke_cert(&req.serial_hex, &req.reason)
        .await
    {
        Ok(rec) => {
            info!(
                "REVOKED certificate serial={} reason='{}' by CN='{}'",
                rec.serial_hex, rec.reason, identity.common_name
            );
            Json(RevokeResponse {
                revoked: rec,
                crl_updated: true,
            })
            .into_response()
        }
        Err(e) => error_response(e),
    }
}

pub fn build_router(state: CaServerState) -> Router {
    Router::new()
        .route("/v1/health", get(handle_health))
        .route("/v1/ca-cert", get(handle_ca_cert))
        .route("/v1/crl", get(handle_crl))
        .route("/v1/ocsp/:serial", get(handle_ocsp))
        .route("/v1/lease", post(handle_lease))
        .route("/v1/enclave/exec", post(handle_enclave_exec))
        .route("/v1/enclave/register", post(handle_enclave_register))
        .route(
            "/v1/audit/unwrap-topology",
            post(handle_audit_unwrap_topology),
        )
        .route("/v1/rewrap", post(handle_rewrap))
        .route("/v1/revoke", post(handle_revoke))
        .with_state(state)
}

pub fn build_mtls_server_config(
    ca_cert_pem: &str,
    server_cert_pem: &str,
    server_key_pem: &str,
) -> AegisResult<Arc<rustls::ServerConfig>> {
    crate::bundle::install_rustls_crypto_provider();
    #[allow(deprecated)]
    let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut root_store = RootCertStore::empty();
    let mut ca_reader = Cursor::new(ca_cert_pem.as_bytes());
    let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| AegisError::CaProvider(format!("Failed to load CA cert PEM: {}", e)))?;
    for c in ca_certs {
        root_store
            .add(c)
            .map_err(|e| AegisError::CaProvider(format!("Failed to add CA root: {}", e)))?;
    }

    let mut server_cert_reader = Cursor::new(server_cert_pem.as_bytes());
    let server_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut server_cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| AegisError::CaProvider(format!("Failed to load server cert PEM: {}", e)))?;

    let mut server_key_reader = Cursor::new(server_key_pem.as_bytes());
    let server_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut server_key_reader)
        .map_err(|e| AegisError::CaProvider(format!("Failed to parse server key PEM: {}", e)))?
        .ok_or_else(|| AegisError::CaProvider("No private key found in server key PEM".into()))?;

    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), crypto_provider.clone())
            .allow_unauthenticated()
            .build()
            .map_err(|e| AegisError::CaProvider(format!("Client verifier build failed: {}", e)))?;

    let mut config = rustls::ServerConfig::builder_with_provider(crypto_provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| AegisError::CaProvider(format!("TLS protocol version config failed: {}", e)))?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(server_certs, server_key)
        .map_err(|e| AegisError::CaProvider(format!("TLS ServerConfig failed: {}", e)))?;

    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Starts the Axum + Rustls mTLS CA & Crown-Jewel Enclave server.
pub async fn run_ca_server(
    policy_file: AegisPolicyFile,
    ca_provider: Arc<dyn CaProvider>,
    bind_override: Option<String>,
) -> AegisResult<()> {
    let bind_str = bind_override.unwrap_or_else(|| policy_file.server.bind_addr.clone());
    let addr: SocketAddr = bind_str
        .parse()
        .map_err(|e| AegisError::Config(format!("Invalid bind_addr '{}': {}", bind_str, e)))?;

    let ca_cert_pem = ca_provider.public_cert_pem().await?;
    let (server_cert_pem, server_key_pem) = ca_provider.server_tls_material().await?;
    let tls_config = build_mtls_server_config(&ca_cert_pem, &server_cert_pem, &server_key_pem)?;

    let policy_engine = Arc::new(PolicyEngine::with_security_configs(
        policy_file.policy.clone(),
        policy_file.tee.clone(),
        policy_file.polymorph.clone(),
        ca_provider.clone(),
        policy_file.server.audit_log_path.clone(),
    ));

    let enclave = Arc::new(CrownJewelEnclave::open(
        policy_file.enclave.vault_dir.clone(),
        policy_file.enclave.fuel_budget,
    )?);

    let state = CaServerState {
        ca_provider: ca_provider.clone(),
        policy_engine,
        enclave,
        require_mtls: policy_file.server.require_mtls,
    };
    let app = build_router(state);
    let acceptor = TlsAcceptor::from(tls_config);
    let listener = TcpListener::bind(addr).await?;

    info!(
        "Aegis-Graph mTLS CA & Crown-Jewel Enclave Server listening on https://{} (backend={}, key_id={}, polymorph={})",
        addr,
        ca_provider.provider_name(),
        ca_provider.key_id(),
        policy_file.polymorph.enable_per_lease_polymorphism
    );

    serve_listener(listener, acceptor, app).await
}

/// Serves connections from a bound `TcpListener` (reusable in integration tests on ephemeral ports).
pub async fn serve_listener(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: Router,
) -> AegisResult<()> {
    loop {
        let (stream, remote_addr) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let app = app.clone();

        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(stream).await {
                Ok(s) => s,
                Err(e) => {
                    warn!("TLS/mTLS handshake rejected from {}: {}", remote_addr, e);
                    return;
                }
            };

            let peer_leaf_der: Option<Vec<u8>> = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .map(|c| c.as_ref().to_vec());

            let io = TokioIo::new(tls_stream);
            let hyper_svc = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
                let mut svc = app.clone();
                let peer_der = peer_leaf_der.clone();
                async move {
                    if let Some(der) = peer_der {
                        req.extensions_mut().insert(PeerClientCertDer(der));
                    }
                    let axum_req = req.map(axum::body::Body::new);
                    svc.call(axum_req).await
                }
            });

            if let Err(e) = AutoConnBuilder::new(TokioExecutor::new())
                .serve_connection(io, hyper_svc)
                .await
            {
                error!("HTTP/TLS connection error from {}: {}", remote_addr, e);
            }
        });
    }
}
