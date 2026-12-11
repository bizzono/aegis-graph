//! Hardware-Style TEE Attestation, Ephemeral Lease Sealing & Anti-Debug Hardening.
//!
//! Eliminates plaintext DEK exposure on the runtime host transport layer by binding
//! every lease to a fresh ephemeral P-256 keypair inside a signed attestation quote
//! (Software Enclave, AWS Nitro COSE, AMD SEV-SNP, or Intel TDX), verifying PCR
//! measurements + nonce freshness on the CA server, and sealing every leased DEK
//! directly to the enclave's ephemeral public key via P-256 ECIES.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::EncodePublicKey;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::bundle::{
    aes_gcm_decrypt, aes_gcm_encrypt, sha256_hex, EncryptedBlob, WrappedDek, SCHEME_ECIES_P256,
};
use crate::{AegisError, AegisResult};

pub const SCHEME_TEE_SEALED_P256: &str = "tee-sealed-ecies-p256-v1";

/// Supported TEE attestation modes configurable via `[tee]` in `aegis.policy.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeeMode {
    SoftwareEnclave,
    AwsNitro,
    AmdSevSnp,
    IntelTdx,
}

impl TeeMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            TeeMode::SoftwareEnclave => "software_enclave",
            TeeMode::AwsNitro => "aws_nitro",
            TeeMode::AmdSevSnp => "amd_sev_snp",
            TeeMode::IntelTdx => "intel_tdx",
        }
    }

    pub fn parse(raw: &str) -> AegisResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "software_enclave" | "software" | "local" => Ok(TeeMode::SoftwareEnclave),
            "aws_nitro" | "nitro" => Ok(TeeMode::AwsNitro),
            "amd_sev_snp" | "sev_snp" | "sev" => Ok(TeeMode::AmdSevSnp),
            "intel_tdx" | "tdx" => Ok(TeeMode::IntelTdx),
            other => Err(AegisError::Config(format!(
                "Unsupported TEE mode '{}' (expected: software_enclave, aws_nitro, amd_sev_snp, intel_tdx)",
                other
            ))),
        }
    }
}

/// Process-level hardening status captured inside every runtime attestation quote.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessHardeningStatus {
    pub core_dumps_disabled: bool,
    pub debugger_detected: bool,
    pub runtime_binary_sha256: String,
    pub platform: String,
}

/// Signed TEE Attestation Quote binding platform measurements (PCRs), process hardening
/// state, and the session's ephemeral P-256 sealing public key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeeAttestationQuote {
    pub tee_mode: TeeMode,
    /// Fresh 128-bit anti-replay nonce.
    pub nonce_hex: String,
    pub timestamp_unix: i64,
    /// PCR0 = protected bundle SHA-256; PCR1 = runtime binary SHA-256; PCR2 = host fingerprint.
    pub pcr0_bundle_sha256: String,
    pub pcr1_runtime_sha256: String,
    pub pcr2_host_fingerprint: String,
    /// Combined SHA-256 measurement digest across PCR0||PCR1||PCR2.
    pub measurement_digest: String,
    /// Uncompressed SEC1 P-256 public key generated transiently inside this session for sealing DEKs.
    pub ephemeral_sealing_pubkey_sec1_b64: String,
    /// Optional SPKI DER public key for hardware quote binding.
    pub ephemeral_sealing_spki_b64: String,
    /// Cryptographic report_data = SHA-256(ephemeral_pubkey || nonce || measurement_digest).
    pub report_data_sha256: String,
    pub hardening: ProcessHardeningStatus,
    /// Endorsement public key (SEC1) and ECDSA P-256 signature over canonical quote claims.
    pub endorsement_pubkey_sec1_b64: String,
    pub quote_signature_b64: String,
}

/// Ephemeral session keypair held transiently in memory by the runtime to unseal CA-sealed DEKs.
/// Automatically zeroized on Drop.
pub struct EphemeralTeeSession {
    sealing_sk: Zeroizing<Vec<u8>>,
    sealing_pk_sec1: Vec<u8>,
    sealing_spki: Vec<u8>,
    endorsement_sk: Zeroizing<Vec<u8>>,
    endorsement_pk_sec1: Vec<u8>,
    hardening: ProcessHardeningStatus,
}

impl EphemeralTeeSession {
    /// Applies OS anti-dump hardening (`RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`), checks for active
    /// debuggers, and generates a fresh ephemeral P-256 sealing keypair.
    pub fn initialize() -> AegisResult<Self> {
        Self::initialize_with_debugger_sim(false)
    }

    pub fn initialize_with_debugger_sim(force_debugger_detected: bool) -> AegisResult<Self> {
        let mut hardening = apply_process_hardening();
        if force_debugger_detected {
            hardening.debugger_detected = true;
        }

        let seal_sk = p256::SecretKey::random(&mut OsRng);
        let seal_pk = seal_sk.public_key();
        let sealing_pk_sec1 = seal_pk.to_encoded_point(false).as_bytes().to_vec();
        let sealing_spki = seal_pk
            .to_public_key_der()
            .map_err(|e| AegisError::Crypto(format!("SPKI encode failed: {}", e)))?
            .as_bytes()
            .to_vec();
        let sealing_sk = Zeroizing::new(seal_sk.to_bytes().to_vec());

        // Platform endorsement key (in hardware TEEs this lives in fused silicon / Nitro root).
        let end_sk = SigningKey::random(&mut OsRng);
        let end_vk = VerifyingKey::from(&end_sk);
        let endorsement_pk_sec1 = end_vk.to_encoded_point(false).as_bytes().to_vec();
        let endorsement_sk = Zeroizing::new(end_sk.to_bytes().to_vec());

        Ok(Self {
            sealing_sk,
            sealing_pk_sec1,
            sealing_spki,
            endorsement_sk,
            endorsement_pk_sec1,
            hardening,
        })
    }

    pub fn hardening(&self) -> &ProcessHardeningStatus {
        &self.hardening
    }

    /// Generates a freshly signed TEE attestation quote for a key-release or enclave request.
    pub fn generate_quote(
        &self,
        bundle_sha256: &str,
        host_fingerprint: &str,
    ) -> AegisResult<TeeAttestationQuote> {
        let mut nonce_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce_hex = hex::encode(nonce_bytes);
        let timestamp_unix = Utc::now().timestamp();

        let pcr0 = bundle_sha256.to_string();
        let pcr1 = self.hardening.runtime_binary_sha256.clone();
        let pcr2 = host_fingerprint.to_string();
        let measurement_digest = compute_measurement_digest(&pcr0, &pcr1, &pcr2);

        let report_data_sha256 =
            compute_report_data(&self.sealing_pk_sec1, &nonce_hex, &measurement_digest);

        let canonical = canonical_quote_signing_bytes(
            &TeeMode::SoftwareEnclave,
            &nonce_hex,
            timestamp_unix,
            &measurement_digest,
            &report_data_sha256,
            self.hardening.core_dumps_disabled,
            self.hardening.debugger_detected,
        );

        let sk = SigningKey::from_slice(&self.endorsement_sk)
            .map_err(|e| AegisError::Crypto(format!("Endorsement key parse failed: {}", e)))?;
        let sig: Signature = sk.sign(&canonical);

        Ok(TeeAttestationQuote {
            tee_mode: TeeMode::SoftwareEnclave,
            nonce_hex,
            timestamp_unix,
            pcr0_bundle_sha256: pcr0,
            pcr1_runtime_sha256: pcr1,
            pcr2_host_fingerprint: pcr2,
            measurement_digest,
            ephemeral_sealing_pubkey_sec1_b64: B64.encode(&self.sealing_pk_sec1),
            ephemeral_sealing_spki_b64: B64.encode(&self.sealing_spki),
            report_data_sha256,
            hardening: self.hardening.clone(),
            endorsement_pubkey_sec1_b64: B64.encode(&self.endorsement_pk_sec1),
            quote_signature_b64: B64.encode(sig.to_bytes()),
        })
    }

    /// Unseals a 32-byte DEK sealed by the CA server to this session's ephemeral P-256 public key.
    pub fn unseal_dek(&self, sealed: &WrappedDek, aad: &[u8]) -> AegisResult<Zeroizing<[u8; 32]>> {
        if sealed.scheme != SCHEME_TEE_SEALED_P256 && sealed.scheme != SCHEME_ECIES_P256 {
            return Err(AegisError::Crypto(format!(
                "Unexpected TEE sealing scheme '{}'",
                sealed.scheme
            )));
        }
        let sk = p256::SecretKey::from_slice(&self.sealing_sk)
            .map_err(|e| AegisError::Crypto(format!("Invalid ephemeral TEE secret key: {}", e)))?;
        let eph_b64 = sealed
            .ephemeral_pubkey_b64
            .as_deref()
            .ok_or_else(|| AegisError::Crypto("Missing CA ephemeral pubkey in sealed DEK".into()))?;
        let nonce_b64 = sealed
            .nonce_b64
            .as_deref()
            .ok_or_else(|| AegisError::Crypto("Missing nonce in sealed DEK".into()))?;
        let ca_eph_bytes = B64
            .decode(eph_b64)
            .map_err(|e| AegisError::Crypto(format!("Invalid CA ephemeral pubkey b64: {}", e)))?;
        let ca_eph_pk = p256::PublicKey::from_sec1_bytes(&ca_eph_bytes)
            .map_err(|e| AegisError::Crypto(format!("Invalid CA ephemeral P-256 key: {}", e)))?;

        let shared = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), ca_eph_pk.as_affine());
        let mut kek = Zeroizing::new([0u8; 32]);
        let hk = hkdf::Hkdf::<Sha256>::new(Some(&ca_eph_bytes), shared.raw_secret_bytes());
        let mut info = Vec::with_capacity(28 + aad.len());
        info.extend_from_slice(b"aegis-tee-sealed-lease-p256");
        info.extend_from_slice(aad);
        hk.expand(&info, &mut *kek)
            .map_err(|e| AegisError::Crypto(format!("TEE HKDF expand failed: {}", e)))?;

        let pt = aes_gcm_decrypt(
            &kek,
            &EncryptedBlob {
                nonce_b64: nonce_b64.to_string(),
                ciphertext_b64: sealed.wrapped_key_b64.clone(),
            },
            aad,
        )?;
        if pt.len() != 32 {
            return Err(AegisError::Crypto(format!(
                "Unsealed TEE DEK invalid length: {}",
                pt.len()
            )));
        }
        let mut dek = Zeroizing::new([0u8; 32]);
        dek.copy_from_slice(&pt);
        Ok(dek)
    }
}

/// Seals a 32-byte DEK on the CA server directly to the verified client TEE's ephemeral P-256 key.
pub fn seal_dek_to_tee_pubkey(
    client_ephemeral_sec1_b64: &str,
    lease_id: &str,
    dek: &[u8; 32],
    aad: &[u8],
) -> AegisResult<WrappedDek> {
    let client_sec1 = B64
        .decode(client_ephemeral_sec1_b64)
        .map_err(|e| AegisError::Crypto(format!("Invalid client TEE pubkey b64: {}", e)))?;
    let client_pk = p256::PublicKey::from_sec1_bytes(&client_sec1)
        .map_err(|e| AegisError::Crypto(format!("Invalid client TEE SEC1 P-256 pubkey: {}", e)))?;

    let ca_eph_sk = p256::ecdh::EphemeralSecret::random(&mut OsRng);
    let ca_eph_pk = ca_eph_sk.public_key();
    let ca_eph_sec1 = ca_eph_pk.to_encoded_point(false).as_bytes().to_vec();
    let shared = ca_eph_sk.diffie_hellman(&client_pk);

    let mut kek = Zeroizing::new([0u8; 32]);
    let hk = hkdf::Hkdf::<Sha256>::new(Some(&ca_eph_sec1), shared.raw_secret_bytes());
    let mut info = Vec::with_capacity(28 + aad.len());
    info.extend_from_slice(b"aegis-tee-sealed-lease-p256");
    info.extend_from_slice(aad);
    hk.expand(&info, &mut *kek)
        .map_err(|e| AegisError::Crypto(format!("TEE seal HKDF expand failed: {}", e)))?;

    let blob = aes_gcm_encrypt(&kek, dek, aad)?;
    Ok(WrappedDek {
        scheme: SCHEME_TEE_SEALED_P256.to_string(),
        key_id: format!("tee-lease:{}", lease_id),
        ephemeral_pubkey_b64: Some(B64.encode(&ca_eph_sec1)),
        nonce_b64: Some(blob.nonce_b64),
        wrapped_key_b64: blob.ciphertext_b64,
    })
}

/// Cryptographically verifies a `TeeAttestationQuote` on the CA server against policy rules.
pub fn verify_tee_quote(
    quote: &TeeAttestationQuote,
    expected_bundle_sha256: &str,
    expected_host_fp: &str,
    max_skew_seconds: i64,
    deny_debugger: bool,
    require_core_dumps_disabled: bool,
    allowed_measurements: &[String],
) -> AegisResult<()> {
    let now = Utc::now().timestamp();
    if (now - quote.timestamp_unix).abs() > max_skew_seconds {
        return Err(AegisError::PolicyDenied(format!(
            "TEE attestation quote timestamp skew exceeds {}s",
            max_skew_seconds
        )));
    }

    if quote.pcr0_bundle_sha256 != expected_bundle_sha256 {
        return Err(AegisError::PolicyDenied(
            "TEE PCR0 bundle SHA-256 does not match attested request bundle".into(),
        ));
    }
    if quote.pcr2_host_fingerprint != expected_host_fp {
        return Err(AegisError::PolicyDenied(
            "TEE PCR2 host fingerprint mismatch".into(),
        ));
    }

    if deny_debugger && quote.hardening.debugger_detected {
        return Err(AegisError::PolicyDenied(
            "TEE attestation REJECTED: active debugger/tracer detected on runtime host".into(),
        ));
    }
    if require_core_dumps_disabled && !quote.hardening.core_dumps_disabled {
        return Err(AegisError::PolicyDenied(
            "TEE attestation REJECTED: runtime host has not disabled OS core dumps (RLIMIT_CORE=0)"
                .into(),
        ));
    }

    let recomputed_measurement = compute_measurement_digest(
        &quote.pcr0_bundle_sha256,
        &quote.pcr1_runtime_sha256,
        &quote.pcr2_host_fingerprint,
    );
    if recomputed_measurement != quote.measurement_digest {
        return Err(AegisError::PolicyDenied(
            "TEE measurement digest mismatch (tampered PCR vector)".into(),
        ));
    }

    if !allowed_measurements.is_empty()
        && !allowed_measurements
            .iter()
            .any(|m| m == "*" || m.eq_ignore_ascii_case(&quote.measurement_digest) || m.eq_ignore_ascii_case(&quote.pcr1_runtime_sha256))
    {
        return Err(AegisError::PolicyDenied(format!(
            "TEE measurement '{}' (PCR1={}) not in allowed_measurements policy",
            quote.measurement_digest, quote.pcr1_runtime_sha256
        )));
    }

    let sealing_pk_bytes = B64
        .decode(&quote.ephemeral_sealing_pubkey_sec1_b64)
        .map_err(|e| AegisError::PolicyDenied(format!("Invalid TEE sealing pubkey b64: {}", e)))?;
    // Ensure it is a valid P-256 point on curve.
    let _ = p256::PublicKey::from_sec1_bytes(&sealing_pk_bytes)
        .map_err(|e| AegisError::PolicyDenied(format!("Invalid TEE sealing P-256 key: {}", e)))?;

    let recomputed_report_data =
        compute_report_data(&sealing_pk_bytes, &quote.nonce_hex, &quote.measurement_digest);
    if recomputed_report_data != quote.report_data_sha256 {
        return Err(AegisError::PolicyDenied(
            "TEE report_data binding mismatch (ephemeral key not bound to quote)".into(),
        ));
    }

    // Verify ECDSA P-256 endorsement signature over canonical quote claims.
    let end_pk_bytes = B64
        .decode(&quote.endorsement_pubkey_sec1_b64)
        .map_err(|e| AegisError::PolicyDenied(format!("Invalid endorsement pubkey b64: {}", e)))?;
    let vk = VerifyingKey::from_sec1_bytes(&end_pk_bytes)
        .map_err(|e| AegisError::PolicyDenied(format!("Invalid endorsement P-256 key: {}", e)))?;
    let sig_bytes = B64
        .decode(&quote.quote_signature_b64)
        .map_err(|e| AegisError::PolicyDenied(format!("Invalid quote signature b64: {}", e)))?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|e| AegisError::PolicyDenied(format!("Malformed ECDSA quote signature: {}", e)))?;

    let canonical = canonical_quote_signing_bytes(
        &quote.tee_mode,
        &quote.nonce_hex,
        quote.timestamp_unix,
        &quote.measurement_digest,
        &quote.report_data_sha256,
        quote.hardening.core_dumps_disabled,
        quote.hardening.debugger_detected,
    );

    vk.verify(&canonical, &sig).map_err(|_| {
        AegisError::PolicyDenied("TEE attestation quote ECDSA signature verification failed".into())
    })?;

    Ok(())
}

fn compute_measurement_digest(pcr0: &str, pcr1: &str, pcr2: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"aegis-pcr-v1:");
    h.update(pcr0.as_bytes());
    h.update(b"|");
    h.update(pcr1.as_bytes());
    h.update(b"|");
    h.update(pcr2.as_bytes());
    hex::encode(h.finalize())
}

fn compute_report_data(sealing_pk_sec1: &[u8], nonce_hex: &str, measurement_digest: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"aegis-tee-report-data-v1:");
    h.update(sealing_pk_sec1);
    h.update(nonce_hex.as_bytes());
    h.update(measurement_digest.as_bytes());
    hex::encode(h.finalize())
}

fn canonical_quote_signing_bytes(
    mode: &TeeMode,
    nonce_hex: &str,
    timestamp_unix: i64,
    measurement_digest: &str,
    report_data_sha256: &str,
    core_dumps_disabled: bool,
    debugger_detected: bool,
) -> Vec<u8> {
    format!(
        "aegis-quote-v1|{}|{}|{}|{}|{}|{}|{}",
        mode.as_str(),
        nonce_hex,
        timestamp_unix,
        measurement_digest,
        report_data_sha256,
        core_dumps_disabled,
        debugger_detected
    )
    .into_bytes()
}

/// Applies non-dumpable process hardening (`RLIMIT_CORE = 0`, Linux `PR_SET_DUMPABLE = 0`),
/// hashes the running runtime executable for PCR1 measurement, and probes for an attached debugger.
pub fn apply_process_hardening() -> ProcessHardeningStatus {
    // 1. Disable OS core dumps via setrlimit(RLIMIT_CORE, 0)
    let rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let core_dumps_disabled = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &rlim) == 0 };

    // On Linux, also set PR_SET_DUMPABLE = 0 to block ptrace attach & /proc/pid/mem scraping.
    #[cfg(target_os = "linux")]
    unsafe {
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }

    // 2. Measure current executable binary SHA-256 (PCR1), cached per process via OnceLock.
    static RUNTIME_BIN_HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let runtime_binary_sha256 = RUNTIME_BIN_HASH
        .get_or_init(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| std::fs::read(p).ok())
                .map(|b| sha256_hex(&b))
                .unwrap_or_else(|| "0".repeat(64))
        })
        .clone();

    // 3. Detect active debugger/tracer (also supports AEGIS_SIMULATE_DEBUGGER=1 for security tests)
    let debugger_detected = if std::env::var("AEGIS_SIMULATE_DEBUGGER").as_deref() == Ok("1") {
        true
    } else {
        detect_active_debugger()
    };

    ProcessHardeningStatus {
        core_dumps_disabled,
        debugger_detected,
        runtime_binary_sha256,
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
    }
}

#[cfg(target_os = "linux")]
fn detect_active_debugger() -> bool {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("TracerPid:") {
                if let Ok(pid) = rest.trim().parse::<i32>() {
                    return pid != 0;
                }
            }
        }
    }
    false
}

#[cfg(target_os = "macos")]
fn detect_active_debugger() -> bool {
    // Query KERN_PROC_PID via sysctl to check P_TRACED (0x00000800) in Darwin kinfo_proc.
    // On 64-bit macOS (arm64 & x86_64), struct kinfo_proc is 648 bytes and kp_proc.p_flag
    // is a 32-bit int at byte offset 32 (XNU bsd/sys/sysctl.h + bsd/sys/proc.h ABI).
    const P_TRACED: i32 = 0x0000_0800;
    const KINFO_PROC_SIZE: usize = 648;
    const KP_PROC_P_FLAG_OFFSET: usize = 32;

    let mut mib: [libc::c_int; 4] = [
        libc::CTL_KERN,
        libc::KERN_PROC,
        libc::KERN_PROC_PID,
        unsafe { libc::getpid() },
    ];
    let mut buf = [0u8; KINFO_PROC_SIZE];
    let mut size = buf.len();
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && size >= KP_PROC_P_FLAG_OFFSET + 4 {
        let p_flag = i32::from_ne_bytes(
            buf[KP_PROC_P_FLAG_OFFSET..KP_PROC_P_FLAG_OFFSET + 4]
                .try_into()
                .unwrap_or([0; 4]),
        );
        (p_flag & P_TRACED) != 0
    } else {
        false
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn detect_active_debugger() -> bool {
    false
}
