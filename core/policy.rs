use std::collections::{HashMap, VecDeque};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::bundle::sha256_hex;
use crate::ca_provider::{
    CaProvider, CaProviderConfig, CertRole, RevocationStatus, VerifiedClientIdentity,
};
use crate::tee_attestation::{verify_tee_quote, TeeAttestationQuote};
use crate::{AegisError, AegisResult};

/// Full declarative policy file loaded from `aegis.policy.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AegisPolicyFile {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub ca_provider: CaProviderConfig,
    #[serde(default)]
    pub policy: PolicyRulesConfig,
    #[serde(default)]
    pub enclave: EnclaveConfig,
    #[serde(default)]
    pub tee: TeePolicyConfig,
    #[serde(default)]
    pub polymorph: PolymorphPolicyConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnclaveConfig {
    #[serde(default = "default_vault_dir")]
    pub vault_dir: PathBuf,
    #[serde(default = "default_fuel_budget")]
    pub fuel_budget: u64,
}

fn default_vault_dir() -> PathBuf {
    PathBuf::from("./ca_state/enclave_vault")
}
fn default_fuel_budget() -> u64 {
    2_000_000
}

impl Default for EnclaveConfig {
    fn default() -> Self {
        Self {
            vault_dir: default_vault_dir(),
            fuel_budget: default_fuel_budget(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeePolicyConfig {
    #[serde(default)]
    pub require_tee_attestation: bool,
    #[serde(default = "default_true")]
    pub require_ephemeral_seal: bool,
    #[serde(default = "default_true")]
    pub deny_debugger: bool,
    #[serde(default)]
    pub require_core_dumps_disabled: bool,
    #[serde(default = "default_wildcard_hosts")]
    pub allowed_measurements: Vec<String>,
}

impl Default for TeePolicyConfig {
    fn default() -> Self {
        Self {
            require_tee_attestation: false,
            require_ephemeral_seal: true,
            deny_debugger: true,
            require_core_dumps_disabled: false,
            allowed_measurements: default_wildcard_hosts(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolymorphPolicyConfig {
    #[serde(default = "default_true")]
    pub enable_per_lease_polymorphism: bool,
}

impl Default for PolymorphPolicyConfig {
    fn default() -> Self {
        Self {
            enable_per_lease_polymorphism: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_bind_addr")]
    pub bind_addr: String,
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    #[serde(default = "default_audit_log_path")]
    pub audit_log_path: PathBuf,
    #[serde(default = "default_crl_path")]
    pub crl_path: PathBuf,
    #[serde(default = "default_revoked_db_path")]
    pub revoked_db_path: PathBuf,
    #[serde(default = "default_true")]
    pub require_mtls: bool,
}

fn default_bind_addr() -> String {
    "127.0.0.1:8443".to_string()
}
fn default_state_dir() -> PathBuf {
    PathBuf::from("./ca_state")
}
fn default_audit_log_path() -> PathBuf {
    PathBuf::from("./ca_state/audit.jsonl")
}
fn default_crl_path() -> PathBuf {
    PathBuf::from("./ca_state/ca.crl.pem")
}
fn default_revoked_db_path() -> PathBuf {
    PathBuf::from("./ca_state/revoked.json")
}
fn default_true() -> bool {
    true
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: default_bind_addr(),
            state_dir: default_state_dir(),
            audit_log_path: default_audit_log_path(),
            crl_path: default_crl_path(),
            revoked_db_path: default_revoked_db_path(),
            require_mtls: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRulesConfig {
    #[serde(default = "default_true")]
    pub enforce_revocation_check: bool,
    #[serde(default = "default_true")]
    pub strict_scope_separation: bool,
    #[serde(default = "default_lease_ttl")]
    pub lease_ttl_seconds: u64,
    #[serde(default = "default_max_unwraps_per_minute")]
    pub max_unwraps_per_minute: u32,
    #[serde(default = "default_max_unwraps_per_session")]
    pub max_unwraps_per_session: u32,
    #[serde(default = "default_max_clock_skew")]
    pub max_attestation_clock_skew_seconds: i64,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    #[serde(default)]
    pub allowed_binary_hashes: Vec<String>,
    #[serde(default = "default_wildcard_hosts")]
    pub allowed_host_fingerprints: Vec<String>,
    #[serde(default = "default_privileged_roles")]
    pub rotation_allowed_roles: Vec<String>,
    #[serde(default = "default_privileged_roles")]
    pub revocation_allowed_roles: Vec<String>,
}

fn default_lease_ttl() -> u64 {
    15
}
fn default_max_unwraps_per_minute() -> u32 {
    120
}
fn default_max_unwraps_per_session() -> u32 {
    500
}
fn default_max_clock_skew() -> i64 {
    300
}
fn default_wildcard_hosts() -> Vec<String> {
    vec!["*".to_string()]
}
fn default_privileged_roles() -> Vec<String> {
    vec!["auditor".to_string(), "admin".to_string()]
}

impl Default for PolicyRulesConfig {
    fn default() -> Self {
        Self {
            enforce_revocation_check: true,
            strict_scope_separation: true,
            lease_ttl_seconds: default_lease_ttl(),
            max_unwraps_per_minute: default_max_unwraps_per_minute(),
            max_unwraps_per_session: default_max_unwraps_per_session(),
            max_attestation_clock_skew_seconds: default_max_clock_skew(),
            valid_from: None,
            valid_until: None,
            allowed_binary_hashes: Vec::new(),
            allowed_host_fingerprints: default_wildcard_hosts(),
            rotation_allowed_roles: default_privileged_roles(),
            revocation_allowed_roles: default_privileged_roles(),
        }
    }
}

impl AegisPolicyFile {
    pub fn load(path: &Path) -> AegisResult<Self> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            AegisError::Config(format!(
                "Failed to read policy file '{}': {}",
                path.display(),
                e
            ))
        })?;
        toml::from_str(&raw).map_err(|e| {
            AegisError::Config(format!(
                "Failed to parse policy TOML '{}': {}",
                path.display(),
                e
            ))
        })
    }
}

/// Environment attestation submitted by runtime/auditor clients on every key-release request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvironmentAttestation {
    pub bundle_id: String,
    pub bundle_sha256: String,
    pub original_wasm_sha256: String,
    pub host_fingerprint: String,
    pub hostname: String,
    pub os_arch: String,
    pub timestamp_unix: i64,
}

/// Computes a deterministic host attestation vector `(host_fingerprint, hostname, os_arch)`.
pub fn compute_local_host_fingerprint() -> (String, String, String) {
    let hostname = std::env::var("AEGIS_HOST_OVERRIDE")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let mut buf = [0u8; 256];
            let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
            if rc == 0 {
                let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                String::from_utf8_lossy(&buf[..end]).to_string()
            } else {
                "unknown-host".to_string()
            }
        });
    let os_arch = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    let fp = if let Ok(explicit) = std::env::var("AEGIS_HOST_FINGERPRINT") {
        if !explicit.trim().is_empty() {
            explicit.trim().to_string()
        } else {
            sha256_hex(format!("aegis-host-v1:{}:{}", hostname, os_arch).as_bytes())
        }
    } else {
        sha256_hex(format!("aegis-host-v1:{}:{}", hostname, os_arch).as_bytes())
    };
    (fp, hostname, os_arch)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestScope {
    RuntimeJitLease,
    CrownJewelEnclaveExec,
    EnclaveVaultRegister,
    AuditTopologyUnwrap,
    CaRotation,
    CertRevocation,
}

impl RequestScope {
    pub fn as_str(self) -> &'static str {
        match self {
            RequestScope::RuntimeJitLease => "runtime_jit_lease",
            RequestScope::CrownJewelEnclaveExec => "crown_jewel_enclave_exec",
            RequestScope::EnclaveVaultRegister => "enclave_vault_register",
            RequestScope::AuditTopologyUnwrap => "audit_topology_unwrap",
            RequestScope::CaRotation => "ca_rotation",
            RequestScope::CertRevocation => "cert_revocation",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PolicyDecision {
    pub allowed: bool,
    pub remaining_in_minute_window: u32,
    pub total_session_unwraps: u32,
}

#[derive(Debug, Default)]
struct ClientRateState {
    minute_window: VecDeque<Instant>,
    total_session: u32,
}

#[derive(Debug, Serialize, Deserialize)]
struct AuditLogEntry {
    timestamp: String,
    decision: String,
    scope: String,
    serial_hex: String,
    common_name: String,
    role: String,
    bundle_id: Option<String>,
    host_fingerprint: Option<String>,
    detail: String,
    prev_hash: String,
    entry_hash: String,
}

struct AuditLogger {
    path: PathBuf,
    last_hash: String,
}

impl AuditLogger {
    fn new(path: PathBuf) -> Self {
        let mut last_hash = "0".repeat(64);
        if path.exists() {
            if let Ok(content) = std::fs::read_to_string(&path) {
                if let Some(last_line) = content.lines().rev().find(|l| !l.trim().is_empty()) {
                    if let Ok(entry) = serde_json::from_str::<AuditLogEntry>(last_line) {
                        last_hash = entry.entry_hash;
                    }
                }
            }
        }
        Self { path, last_hash }
    }

    fn append(
        &mut self,
        decision: &str,
        scope: RequestScope,
        identity: &VerifiedClientIdentity,
        attestation: Option<&EnvironmentAttestation>,
        detail: &str,
    ) {
        let timestamp = Utc::now().to_rfc3339();
        let bundle_id = attestation.map(|a| a.bundle_id.clone());
        let host_fingerprint = attestation.map(|a| a.host_fingerprint.clone());
        let prev_hash = self.last_hash.clone();

        let hash_input = format!(
            "{}|{}|{}|{}|{}|{}|{:?}|{:?}|{}",
            prev_hash,
            timestamp,
            decision,
            scope.as_str(),
            identity.serial_hex,
            identity.role,
            bundle_id,
            host_fingerprint,
            detail
        );
        let entry_hash = sha256_hex(hash_input.as_bytes());
        self.last_hash = entry_hash.clone();

        let entry = AuditLogEntry {
            timestamp,
            decision: decision.to_string(),
            scope: scope.as_str().to_string(),
            serial_hex: identity.serial_hex.clone(),
            common_name: identity.common_name.clone(),
            role: identity.role.to_string(),
            bundle_id,
            host_fingerprint,
            detail: detail.to_string(),
            prev_hash,
            entry_hash,
        };

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&self.path) {
            if let Ok(line) = serde_json::to_string(&entry) {
                let _ = writeln!(file, "{}", line);
            }
        }
    }
}

/// Evaluates X.509 certificate validity, CRL/OCSP revocation, role scope separation,
/// environment attestation, expiration windows, and anti-scraping rate limits.
pub struct PolicyEngine {
    rules: PolicyRulesConfig,
    tee: TeePolicyConfig,
    polymorph: PolymorphPolicyConfig,
    ca_provider: Arc<dyn CaProvider>,
    rate_limits: Mutex<HashMap<String, ClientRateState>>,
    audit: Mutex<AuditLogger>,
}

impl PolicyEngine {
    pub fn new(
        rules: PolicyRulesConfig,
        ca_provider: Arc<dyn CaProvider>,
        audit_log_path: PathBuf,
    ) -> Self {
        Self::with_security_configs(
            rules,
            TeePolicyConfig::default(),
            PolymorphPolicyConfig::default(),
            ca_provider,
            audit_log_path,
        )
    }

    pub fn with_security_configs(
        rules: PolicyRulesConfig,
        tee: TeePolicyConfig,
        polymorph: PolymorphPolicyConfig,
        ca_provider: Arc<dyn CaProvider>,
        audit_log_path: PathBuf,
    ) -> Self {
        Self {
            rules,
            tee,
            polymorph,
            ca_provider,
            rate_limits: Mutex::new(HashMap::new()),
            audit: Mutex::new(AuditLogger::new(audit_log_path)),
        }
    }

    pub fn rules(&self) -> &PolicyRulesConfig {
        &self.rules
    }

    pub fn tee_config(&self) -> &TeePolicyConfig {
        &self.tee
    }

    pub fn polymorph_enabled(&self) -> bool {
        self.polymorph.enable_per_lease_polymorphism
    }

    /// Evaluates optional or mandatory TEE attestation quotes and logs any violation to audit log.
    pub fn evaluate_tee_quote(
        &self,
        identity: &VerifiedClientIdentity,
        scope: RequestScope,
        attestation: &EnvironmentAttestation,
        quote: Option<&TeeAttestationQuote>,
    ) -> AegisResult<bool> {
        let Some(q) = quote else {
            if self.tee.require_tee_attestation {
                let msg = "Policy requires signed TEE attestation quote on every key-release request"
                    .to_string();
                self.log_decision("DENY_TEE_REQUIRED", scope, identity, Some(attestation), &msg);
                return Err(AegisError::PolicyDenied(msg));
            }
            return Ok(false);
        };

        if let Err(err) = verify_tee_quote(
            q,
            &attestation.bundle_sha256,
            &attestation.host_fingerprint,
            self.rules.max_attestation_clock_skew_seconds,
            self.tee.deny_debugger,
            self.tee.require_core_dumps_disabled,
            &self.tee.allowed_measurements,
        ) {
            let msg = err.to_string();
            self.log_decision("DENY_TEE_ATTESTATION", scope, identity, Some(attestation), &msg);
            return Err(err);
        }

        Ok(self.tee.require_ephemeral_seal)
    }

    pub fn record_security_alert(
        &self,
        code: &str,
        scope: RequestScope,
        identity: &VerifiedClientIdentity,
        attestation: Option<&EnvironmentAttestation>,
        detail: &str,
    ) {
        self.log_decision(code, scope, identity, attestation, detail);
    }

    fn log_decision(
        &self,
        decision: &str,
        scope: RequestScope,
        identity: &VerifiedClientIdentity,
        attestation: Option<&EnvironmentAttestation>,
        detail: &str,
    ) {
        if let Ok(mut logger) = self.audit.lock() {
            logger.append(decision, scope, identity, attestation, detail);
        }
    }

    pub async fn evaluate(
        &self,
        identity: &VerifiedClientIdentity,
        scope: RequestScope,
        attestation: Option<&EnvironmentAttestation>,
        unwrap_cost: u32,
    ) -> AegisResult<PolicyDecision> {
        let now_dt = Utc::now();
        let now_unix = now_dt.timestamp();

        // 1. X.509 certificate temporal validity check
        if now_unix < identity.not_before_unix || now_unix > identity.not_after_unix {
            let msg = format!(
                "Client certificate {} ({}) is outside its X.509 validity window",
                identity.serial_hex, identity.common_name
            );
            self.log_decision("DENY", scope, identity, attestation, &msg);
            return Err(AegisError::PolicyDenied(msg));
        }

        // 2. Live CRL / OCSP revocation check
        if self.rules.enforce_revocation_check {
            match self.ca_provider.check_revocation(&identity.serial_hex).await? {
                RevocationStatus::Good => {}
                RevocationStatus::Revoked { revoked_at, reason } => {
                    let msg = format!(
                        "Certificate serial {} ({}) was REVOKED at {} (reason: {})",
                        identity.serial_hex,
                        identity.common_name,
                        revoked_at.to_rfc3339(),
                        reason
                    );
                    self.log_decision("DENY_REVOKED", scope, identity, attestation, &msg);
                    return Err(AegisError::CertRevoked(msg));
                }
            }
        }

        // 3. Strict scope separation by X.509 subject/SAN role claim
        if self.rules.strict_scope_separation {
            match scope {
                RequestScope::RuntimeJitLease | RequestScope::CrownJewelEnclaveExec => {
                    if identity.role != CertRole::Runtime {
                        let msg = format!(
                            "Scope violation: cert '{}' has role={} but {} strictly requires role=runtime",
                            identity.common_name,
                            identity.role,
                            scope.as_str()
                        );
                        self.log_decision("DENY_SCOPE", scope, identity, attestation, &msg);
                        return Err(AegisError::ScopeViolation(msg));
                    }
                }
                RequestScope::AuditTopologyUnwrap => {
                    if identity.role != CertRole::Auditor {
                        let msg = format!(
                            "Scope violation: cert '{}' has role={} but topology manifest unwrapping strictly requires role=auditor",
                            identity.common_name, identity.role
                        );
                        self.log_decision("DENY_SCOPE", scope, identity, attestation, &msg);
                        return Err(AegisError::ScopeViolation(msg));
                    }
                }
                RequestScope::CaRotation | RequestScope::EnclaveVaultRegister => {
                    let allowed = self
                        .rules
                        .rotation_allowed_roles
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(identity.role.as_str()));
                    if !allowed {
                        let msg = format!(
                            "Scope violation: role={} is not permitted for {} (allowed: {:?})",
                            identity.role,
                            scope.as_str(),
                            self.rules.rotation_allowed_roles
                        );
                        self.log_decision("DENY_SCOPE", scope, identity, attestation, &msg);
                        return Err(AegisError::ScopeViolation(msg));
                    }
                }
                RequestScope::CertRevocation => {
                    let allowed = self
                        .rules
                        .revocation_allowed_roles
                        .iter()
                        .any(|r| r.eq_ignore_ascii_case(identity.role.as_str()));
                    if !allowed {
                        let msg = format!(
                            "Scope violation: role={} is not permitted to revoke certificates (allowed: {:?})",
                            identity.role, self.rules.revocation_allowed_roles
                        );
                        self.log_decision("DENY_SCOPE", scope, identity, attestation, &msg);
                        return Err(AegisError::ScopeViolation(msg));
                    }
                }
            }
        }

        // 4. Policy expiration window check (`valid_from` .. `valid_until`)
        if let Some(vf) = &self.rules.valid_from {
            let vf_dt = DateTime::parse_from_rfc3339(vf)
                .map_err(|e| AegisError::Config(format!("Invalid policy valid_from: {}", e)))?
                .with_timezone(&Utc);
            if now_dt < vf_dt {
                let msg = format!("Policy activation window has not opened yet (valid_from={})", vf);
                self.log_decision("DENY_WINDOW", scope, identity, attestation, &msg);
                return Err(AegisError::PolicyDenied(msg));
            }
        }
        if let Some(vu) = &self.rules.valid_until {
            let vu_dt = DateTime::parse_from_rfc3339(vu)
                .map_err(|e| AegisError::Config(format!("Invalid policy valid_until: {}", e)))?
                .with_timezone(&Utc);
            if now_dt > vu_dt {
                let msg = format!("Policy expiration window exceeded (valid_until={})", vu);
                self.log_decision("DENY_EXPIRED", scope, identity, attestation, &msg);
                return Err(AegisError::PolicyDenied(msg));
            }
        }

        // 5. Environment attestation verification (for runtime leases, enclave exec, and audit unwraps)
        if matches!(
            scope,
            RequestScope::RuntimeJitLease
                | RequestScope::CrownJewelEnclaveExec
                | RequestScope::AuditTopologyUnwrap
        ) {
            let att = attestation.ok_or_else(|| {
                let msg = "Missing environment attestation payload".to_string();
                self.log_decision("DENY_ATTESTATION", scope, identity, None, &msg);
                AegisError::PolicyDenied(msg)
            })?;

            // Clock skew / replay check
            let skew = (now_unix - att.timestamp_unix).abs();
            if skew > self.rules.max_attestation_clock_skew_seconds {
                let msg = format!(
                    "Attestation timestamp skew {}s exceeds maximum {}s",
                    skew, self.rules.max_attestation_clock_skew_seconds
                );
                self.log_decision("DENY_ATTESTATION", scope, identity, Some(att), &msg);
                return Err(AegisError::PolicyDenied(msg));
            }

            // Host fingerprint allowlist check
            let host_allowed = self.rules.allowed_host_fingerprints.iter().any(|allowed| {
                allowed == "*" || allowed.eq_ignore_ascii_case(&att.host_fingerprint)
            });
            if !host_allowed {
                let msg = format!(
                    "Host fingerprint '{}' (hostname={}) is not in allowed_host_fingerprints",
                    att.host_fingerprint, att.hostname
                );
                self.log_decision("DENY_HOST", scope, identity, Some(att), &msg);
                return Err(AegisError::PolicyDenied(msg));
            }

            // Binary SHA-256 hash allowlist check (if configured)
            if !self.rules.allowed_binary_hashes.is_empty() {
                let hash_ok = self.rules.allowed_binary_hashes.iter().any(|allowed| {
                    allowed.eq_ignore_ascii_case(&att.bundle_sha256)
                        || allowed.eq_ignore_ascii_case(&att.original_wasm_sha256)
                });
                if !hash_ok {
                    let msg = format!(
                        "Binary SHA-256 attestation mismatch (bundle={}, original_wasm={}) against policy allowed_binary_hashes",
                        att.bundle_sha256, att.original_wasm_sha256
                    );
                    self.log_decision("DENY_BINARY_HASH", scope, identity, Some(att), &msg);
                    return Err(AegisError::PolicyDenied(msg));
                }
            }
        }

        // 6. Anti-scraping sliding-window rate limiter (per client certificate serial)
        let (remaining, total_session) = if unwrap_cost > 0 {
            let mut map = self.rate_limits.lock().unwrap();
            let state = map.entry(identity.serial_hex.clone()).or_default();
            let now_inst = Instant::now();
            let cutoff = now_inst
                .checked_sub(Duration::from_secs(60))
                .unwrap_or(now_inst);
            while let Some(&front) = state.minute_window.front() {
                if front < cutoff {
                    state.minute_window.pop_front();
                } else {
                    break;
                }
            }

            let in_window = state.minute_window.len() as u32;
            if in_window + unwrap_cost > self.rules.max_unwraps_per_minute {
                let msg = format!(
                    "Anti-scraping rate limit exceeded for cert {}: {}/min (max {}/min)",
                    identity.serial_hex,
                    in_window + unwrap_cost,
                    self.rules.max_unwraps_per_minute
                );
                drop(map);
                self.log_decision("DENY_RATE_LIMIT", scope, identity, attestation, &msg);
                return Err(AegisError::RateLimited(msg));
            }
            if state.total_session + unwrap_cost > self.rules.max_unwraps_per_session {
                let msg = format!(
                    "Session unwrap cap exceeded for cert {}: {} (max {})",
                    identity.serial_hex,
                    state.total_session + unwrap_cost,
                    self.rules.max_unwraps_per_session
                );
                drop(map);
                self.log_decision("DENY_SESSION_LIMIT", scope, identity, attestation, &msg);
                return Err(AegisError::RateLimited(msg));
            }

            for _ in 0..unwrap_cost {
                state.minute_window.push_back(now_inst);
            }
            state.total_session += unwrap_cost;
            let rem = self
                .rules
                .max_unwraps_per_minute
                .saturating_sub(state.minute_window.len() as u32);
            (rem, state.total_session)
        } else {
            (self.rules.max_unwraps_per_minute, 0)
        };

        self.log_decision(
            "ALLOW",
            scope,
            identity,
            attestation,
            &format!(
                "Policy satisfied (remaining_in_window={}, session_unwraps={})",
                remaining, total_session
            ),
        );

        Ok(PolicyDecision {
            allowed: true,
            remaining_in_minute_window: remaining,
            total_session_unwraps: total_session,
        })
    }
}
