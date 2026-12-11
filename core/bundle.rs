use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hkdf::Hkdf;
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rand::rngs::OsRng;
use rand::RngCore;
use rsa::Oaep;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_parser::prelude::FromDer;
use zeroize::{Zeroize, Zeroizing};

use crate::{AegisError, AegisResult};

pub const BUNDLE_FORMAT_VERSION: &str = "aegis-graph/v1";
pub const SCHEME_ECIES_P256: &str = "ecies-p256-aes256gcm";
pub const SCHEME_RSA_OAEP: &str = "rsa-oaep-sha256";
pub const SCHEME_VAULT_TRANSIT: &str = "vault-transit";
pub const SCHEME_AWS_KMS: &str = "aws-kms";

static TOTAL_BYTES_WIPED: AtomicU64 = AtomicU64::new(0);
static TOTAL_PAGES_WIPED: AtomicU64 = AtomicU64::new(0);

pub fn install_rustls_crypto_provider() {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Returns cumulative telemetry `(pages_wiped, bytes_wiped)` across all `SecurePage` allocations.
pub fn secure_memory_wipe_stats() -> (u64, u64) {
    (
        TOTAL_PAGES_WIPED.load(Ordering::Relaxed),
        TOTAL_BYTES_WIPED.load(Ordering::Relaxed),
    )
}

/// Non-dumpable, swap-locked (`mlock`) memory buffer that cryptographically wipes itself on Drop.
///
/// Used by the JIT runtime and CA unwrap boundary so decrypted Wasm function bodies,
/// stack signatures, and ephemeral DEKs are never swapped to disk or captured in core dumps.
pub struct SecurePage {
    ptr: *mut u8,
    len: usize,
    alloc_len: usize,
    used_mmap: bool,
    locked: bool,
}

// SAFETY: SecurePage owns its isolated memory mapping exclusively with no interior mutability.
unsafe impl Send for SecurePage {}
unsafe impl Sync for SecurePage {}

impl SecurePage {
    pub fn from_slice(data: &[u8]) -> AegisResult<Self> {
        let mut page = Self::allocate(data.len())?;
        page.as_mut_slice().copy_from_slice(data);
        Ok(page)
    }

    pub fn allocate(len: usize) -> AegisResult<Self> {
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let page_size = if page_size == 0 { 4096 } else { page_size };
        let min_len = len.max(1);
        let alloc_len = ((min_len + page_size - 1) / page_size) * page_size;

        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                alloc_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };

        if ptr == libc::MAP_FAILED || ptr.is_null() {
            return Err(AegisError::Runtime(format!(
                "Failed to allocate non-dumpable SecurePage of {} bytes",
                alloc_len
            )));
        }

        // Best-effort mlock (prevents swapping plaintext frames to disk).
        let locked = unsafe { libc::mlock(ptr, alloc_len) == 0 };

        // On Linux, explicitly mark page MADV_DONTDUMP to block core-dump scraping.
        #[cfg(target_os = "linux")]
        unsafe {
            let _ = libc::madvise(ptr, alloc_len, libc::MADV_DONTDUMP);
        }

        // Zero-initialize full page before returning.
        unsafe {
            let slice = std::slice::from_raw_parts_mut(ptr as *mut u8, alloc_len);
            slice.zeroize();
        }

        Ok(Self {
            ptr: ptr as *mut u8,
            len,
            alloc_len,
            used_mmap: true,
            locked,
        })
    }

    pub fn as_slice(&self) -> &[u8] {
        if self.len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
        }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        if self.len == 0 {
            &mut []
        } else {
            unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
        }
    }

    pub fn is_mlocked(&self) -> bool {
        self.locked
    }

    pub fn allocated_bytes(&self) -> usize {
        self.alloc_len
    }
}

impl Deref for SecurePage {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl DerefMut for SecurePage {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl Drop for SecurePage {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.alloc_len > 0 {
            unsafe {
                let full_slice = std::slice::from_raw_parts_mut(self.ptr, self.alloc_len);
                full_slice.zeroize();
                if self.locked {
                    let _ = libc::munlock(self.ptr as *const libc::c_void, self.alloc_len);
                }
                if self.used_mmap {
                    let _ = libc::munmap(self.ptr as *mut libc::c_void, self.alloc_len);
                }
            }
            TOTAL_PAGES_WIPED.fetch_add(1, Ordering::Relaxed);
            TOTAL_BYTES_WIPED.fetch_add(self.alloc_len as u64, Ordering::Relaxed);
            self.ptr = std::ptr::null_mut();
            self.len = 0;
            self.alloc_len = 0;
        }
    }
}

/// Generates a fresh 256-bit ephemeral AES-256-GCM DEK in a Zeroizing container.
pub fn generate_ephemeral_dek() -> Zeroizing<[u8; 32]> {
    let mut dek = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *dek);
    dek
}

/// Authenticated AES-256-GCM ciphertext blob.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedBlob {
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Envelope-wrapped DEK encrypted under a CA/KMS public key (zero plaintext keys stored).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappedDek {
    pub scheme: String,
    pub key_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ephemeral_pubkey_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce_b64: Option<String>,
    pub wrapped_key_b64: String,
}

pub fn aes_gcm_encrypt(dek: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> AegisResult<EncryptedBlob> {
    let cipher = Aes256Gcm::new_from_slice(dek)
        .map_err(|e| AegisError::Crypto(format!("AES-256-GCM init failed: {}", e)))?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| AegisError::Crypto(format!("AES-256-GCM encrypt failed: {}", e)))?;

    Ok(EncryptedBlob {
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ct),
    })
}

pub fn aes_gcm_decrypt(
    dek: &[u8; 32],
    blob: &EncryptedBlob,
    aad: &[u8],
) -> AegisResult<Zeroizing<Vec<u8>>> {
    let cipher = Aes256Gcm::new_from_slice(dek)
        .map_err(|e| AegisError::Crypto(format!("AES-256-GCM init failed: {}", e)))?;
    let nonce_bytes = B64
        .decode(&blob.nonce_b64)
        .map_err(|e| AegisError::Crypto(format!("Invalid nonce base64: {}", e)))?;
    let nonce_arr: [u8; 12] = nonce_bytes
        .try_into()
        .map_err(|_| AegisError::Crypto("Invalid AES-GCM nonce length".into()))?;
    let ct = B64
        .decode(&blob.ciphertext_b64)
        .map_err(|e| AegisError::Crypto(format!("Invalid ciphertext base64: {}", e)))?;
    let nonce = Nonce::from(nonce_arr);
    let pt = cipher
        .decrypt(&nonce, Payload { msg: &ct, aad })
        .map_err(|_| {
            AegisError::Crypto(
                "AES-256-GCM authentication failed (wrong DEK, tampered ciphertext, or AAD mismatch)"
                    .into(),
            )
        })?;
    Ok(Zeroizing::new(pt))
}

/// Computes SHA-256 hex digest of bytes.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Parses an X.509 PEM certificate and extracts `(der_bytes, spki_der_bytes, fingerprint_sha256)`.
pub fn parse_x509_cert_pem(cert_pem: &str) -> AegisResult<(Vec<u8>, Vec<u8>, String)> {
    let parsed_pem = pem::parse(cert_pem)
        .map_err(|e| AegisError::Crypto(format!("Failed to parse X.509 PEM: {}", e)))?;
    let der = parsed_pem.contents().to_vec();
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(&der)
        .map_err(|e| AegisError::Crypto(format!("Failed to parse X.509 DER: {}", e)))?;
    let spki_der = cert.public_key().raw.to_vec();
    let fp = sha256_hex(&der);
    Ok((der, spki_der, fp))
}

/// Envelope-wraps a 32-byte DEK using ONLY an X.509 certificate's public key (P-256 ECIES or RSA-OAEP).
pub fn wrap_dek_with_cert_pem(
    cert_pem: &str,
    key_id: &str,
    dek: &[u8; 32],
    aad: &[u8],
) -> AegisResult<WrappedDek> {
    let (_, spki_der, _) = parse_x509_cert_pem(cert_pem)?;

    // Attempt P-256 first (default for built-in rcgen X.509 CA certs).
    if let Ok(ca_pub) = p256::PublicKey::from_public_key_der(&spki_der) {
        let eph_sk = EphemeralSecret::random(&mut OsRng);
        let eph_pk = eph_sk.public_key();
        let eph_pk_bytes = eph_pk.to_encoded_point(false).as_bytes().to_vec();
        let shared = eph_sk.diffie_hellman(&ca_pub);

        let mut kek = Zeroizing::new([0u8; 32]);
        let hk = Hkdf::<Sha256>::new(Some(&eph_pk_bytes), shared.raw_secret_bytes());
        let mut info = Vec::with_capacity(25 + aad.len());
        info.extend_from_slice(b"aegis-graph-ecies-p256-v1");
        info.extend_from_slice(aad);
        hk.expand(&info, &mut *kek)
            .map_err(|e| AegisError::Crypto(format!("HKDF expand failed: {}", e)))?;

        let blob = aes_gcm_encrypt(&kek, dek, aad)?;
        return Ok(WrappedDek {
            scheme: SCHEME_ECIES_P256.to_string(),
            key_id: key_id.to_string(),
            ephemeral_pubkey_b64: Some(B64.encode(&eph_pk_bytes)),
            nonce_b64: Some(blob.nonce_b64),
            wrapped_key_b64: blob.ciphertext_b64,
        });
    }

    // Fallback to RSA-OAEP-SHA256 for RSA X.509 CA certificates.
    if let Ok(rsa_pub) = rsa::RsaPublicKey::from_public_key_der(&spki_der) {
        let padding = Oaep::new::<Sha256>();
        // Bind AAD into a 64-byte payload: dek (32) || sha256(aad) (32)
        let aad_hash = Sha256::digest(aad);
        let mut payload = Zeroizing::new([0u8; 64]);
        payload[..32].copy_from_slice(dek);
        payload[32..].copy_from_slice(&aad_hash);
        let ct = rsa_pub
            .encrypt(&mut OsRng, padding, &*payload)
            .map_err(|e| AegisError::Crypto(format!("RSA-OAEP wrap failed: {}", e)))?;
        return Ok(WrappedDek {
            scheme: SCHEME_RSA_OAEP.to_string(),
            key_id: key_id.to_string(),
            ephemeral_pubkey_b64: None,
            nonce_b64: None,
            wrapped_key_b64: B64.encode(ct),
        });
    }

    Err(AegisError::Crypto(
        "Unsupported CA public key algorithm (expected ECDSA/ECDH P-256 or RSA)".into(),
    ))
}

/// Unwraps a 32-byte DEK using the CA's private key PKCS#8 PEM (only inside CA boundary).
pub fn unwrap_dek_with_private_key_pem(
    private_key_pem: &str,
    wrapped: &WrappedDek,
    aad: &[u8],
) -> AegisResult<Zeroizing<[u8; 32]>> {
    match wrapped.scheme.as_str() {
        SCHEME_ECIES_P256 => {
            let ca_sk = p256::SecretKey::from_pkcs8_pem(private_key_pem)
                .map_err(|e| AegisError::Crypto(format!("Invalid P-256 private key PEM: {}", e)))?;
            let eph_b64 = wrapped.ephemeral_pubkey_b64.as_deref().ok_or_else(|| {
                AegisError::Crypto("Missing ephemeral_pubkey_b64 for ECIES unwrap".into())
            })?;
            let nonce_b64 = wrapped
                .nonce_b64
                .as_deref()
                .ok_or_else(|| AegisError::Crypto("Missing nonce_b64 for ECIES unwrap".into()))?;
            let eph_pk_bytes = B64
                .decode(eph_b64)
                .map_err(|e| AegisError::Crypto(format!("Invalid ephemeral pubkey b64: {}", e)))?;
            let eph_pk = p256::PublicKey::from_sec1_bytes(&eph_pk_bytes)
                .map_err(|e| AegisError::Crypto(format!("Invalid SEC1 P-256 pubkey: {}", e)))?;

            let shared = p256::ecdh::diffie_hellman(ca_sk.to_nonzero_scalar(), eph_pk.as_affine());
            let mut kek = Zeroizing::new([0u8; 32]);
            let hk = Hkdf::<Sha256>::new(Some(&eph_pk_bytes), shared.raw_secret_bytes());
            let mut info = Vec::with_capacity(25 + aad.len());
            info.extend_from_slice(b"aegis-graph-ecies-p256-v1");
            info.extend_from_slice(aad);
            hk.expand(&info, &mut *kek)
                .map_err(|e| AegisError::Crypto(format!("HKDF expand failed: {}", e)))?;

            let blob = EncryptedBlob {
                nonce_b64: nonce_b64.to_string(),
                ciphertext_b64: wrapped.wrapped_key_b64.clone(),
            };
            let pt = aes_gcm_decrypt(&kek, &blob, aad)?;
            if pt.len() != 32 {
                return Err(AegisError::Crypto(format!(
                    "Unwrapped DEK has unexpected length: {}",
                    pt.len()
                )));
            }
            let mut dek = Zeroizing::new([0u8; 32]);
            dek.copy_from_slice(&pt);
            Ok(dek)
        }
        SCHEME_RSA_OAEP => {
            let rsa_sk = rsa::RsaPrivateKey::from_pkcs8_pem(private_key_pem)
                .map_err(|e| AegisError::Crypto(format!("Invalid RSA private key PEM: {}", e)))?;
            let ct = B64
                .decode(&wrapped.wrapped_key_b64)
                .map_err(|e| AegisError::Crypto(format!("Invalid RSA wrapped key b64: {}", e)))?;
            let padding = Oaep::new::<Sha256>();
            let pt = Zeroizing::new(
                rsa_sk
                    .decrypt(padding, &ct)
                    .map_err(|e| AegisError::Crypto(format!("RSA-OAEP unwrap failed: {}", e)))?,
            );
            if pt.len() != 64 {
                return Err(AegisError::Crypto("Invalid RSA-OAEP DEK payload length".into()));
            }
            let expected_aad_hash = Sha256::digest(aad);
            if pt[32..] != expected_aad_hash[..] {
                return Err(AegisError::Crypto(
                    "RSA-OAEP AAD binding verification failed".into(),
                ));
            }
            let mut dek = Zeroizing::new([0u8; 32]);
            dek.copy_from_slice(&pt[..32]);
            Ok(dek)
        }
        other => Err(AegisError::Crypto(format!(
            "Unsupported local envelope wrap scheme '{}'",
            other
        ))),
    }
}

/// WebAssembly value types serialized cleanly across Rust & Python.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WasmValType {
    I32,
    I64,
    F32,
    F64,
    V128,
    FuncRef,
    ExternRef,
}

impl WasmValType {
    pub fn to_encoder(self) -> wasm_encoder::ValType {
        match self {
            WasmValType::I32 => wasm_encoder::ValType::I32,
            WasmValType::I64 => wasm_encoder::ValType::I64,
            WasmValType::F32 => wasm_encoder::ValType::F32,
            WasmValType::F64 => wasm_encoder::ValType::F64,
            WasmValType::V128 => wasm_encoder::ValType::V128,
            WasmValType::FuncRef => wasm_encoder::ValType::FUNCREF,
            WasmValType::ExternRef => wasm_encoder::ValType::EXTERNREF,
        }
    }

    pub fn from_parser(vt: wasmparser::ValType) -> AegisResult<Self> {
        match vt {
            wasmparser::ValType::I32 => Ok(WasmValType::I32),
            wasmparser::ValType::I64 => Ok(WasmValType::I64),
            wasmparser::ValType::F32 => Ok(WasmValType::F32),
            wasmparser::ValType::F64 => Ok(WasmValType::F64),
            wasmparser::ValType::V128 => Ok(WasmValType::V128),
            wasmparser::ValType::Ref(r) if r.is_func_ref() => Ok(WasmValType::FuncRef),
            wasmparser::ValType::Ref(_) => Ok(WasmValType::ExternRef),
        }
    }
}

/// Layer 0 (Plaintext inside encrypted manifest): exports, memory, globals, structural checksums.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportRecord {
    pub name: String,
    pub opaque_fn_id: String,
    pub sig_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataSegmentSpec {
    pub offset: u32,
    pub bytes_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemorySpec {
    pub min_pages: u64,
    pub max_pages: Option<u64>,
    pub data_segments: Vec<DataSegmentSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalSpec {
    pub index: u32,
    pub val_type: WasmValType,
    pub mutable: bool,
    pub init_i32: Option<i32>,
    pub init_i64: Option<i64>,
    pub init_f32: Option<f32>,
    pub init_f64: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalImportSpec {
    pub module: String,
    pub name: String,
    pub params: Vec<WasmValType>,
    pub results: Vec<WasmValType>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndirectCallSiteSpec {
    pub slot_idx: u32,
    pub table_index: u32,
    pub expected_params: Vec<WasmValType>,
    pub expected_results: Vec<WasmValType>,
}

/// Controls where a shattered function is permitted to execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionLocality {
    /// Function body resides encrypted in client `.aegis` and executes via ephemeral JIT leases.
    #[default]
    ClientLeased,
    /// Crown-Jewel IP: function body is STRIPPED from client `.aegis` (0 bytes on client)
    /// and executes ONLY inside the CA/Enclave server via `/v1/enclave/exec`.
    EnclaveOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleManifestPayload {
    pub exports: Vec<ExportRecord>,
    pub memory: Option<MemorySpec>,
    pub globals: Vec<GlobalSpec>,
    #[serde(default)]
    pub external_imports: Vec<ExternalImportSpec>,
    #[serde(default)]
    pub has_indirect_table: bool,
    #[serde(default)]
    pub crown_jewel_ids: Vec<String>,
    pub function_count: usize,
    pub edge_count: usize,
    pub structural_digest_sha256: String,
}

/// Layer 1 (Plaintext inside encrypted function body): rewritten isolated Wasm body + opaque edge slots.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionBodyPayload {
    pub opaque_fn_id: String,
    pub sig_id: String,
    /// Valid Wasm Code-section function body bytes (locals + operators) where all internal calls
    /// target per-function local import indices `[external_import_count .. +edge_slots.len()]`.
    pub rewritten_body_wasm_b64: String,
    /// Ordered opaque edge IDs mapped to local call import indices.
    pub edge_slots: Vec<String>,
    /// Number of fixed external host imports (e.g. WASI) preceding `edge_slots`.
    #[serde(default)]
    pub external_import_count: u32,
    /// Shattered `call_indirect` dispatch trampolines placed after `edge_slots`.
    #[serde(default)]
    pub indirect_call_sites: Vec<IndirectCallSiteSpec>,
    /// Canonical disassembled instructions (with `@edge_...` call targets) for AI semantic lifting.
    pub instruction_ir: Vec<String>,
    pub uses_memory: bool,
    pub used_globals: Vec<u32>,
    pub instruction_count: usize,
}

/// Layer 2 (Plaintext inside encrypted call-graph edge): indirect dispatch target & type contract.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallEdgePayload {
    pub edge_id: String,
    pub src_opaque_id: String,
    pub dst_opaque_id: String,
    pub call_site_index: u32,
    pub edge_kind: String,
    #[serde(default)]
    pub dst_locality: ExecutionLocality,
    pub target_sig_id: String,
    pub target_params: Vec<WasmValType>,
    pub target_results: Vec<WasmValType>,
}

/// Layer 3 (Plaintext inside encrypted signature): function type/stack signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionSignaturePayload {
    pub sig_id: String,
    pub opaque_fn_id: String,
    pub params: Vec<WasmValType>,
    pub results: Vec<WasmValType>,
    pub locals: Vec<(u32, WasmValType)>,
    pub max_stack_depth: u32,
    pub export_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedManifestEntry {
    pub manifest_id: String,
    pub ciphertext: EncryptedBlob,
    pub wrapped_dek: WrappedDek,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedFunctionEntry {
    pub opaque_fn_id: String,
    pub sig_id: String,
    #[serde(default)]
    pub execution_locality: ExecutionLocality,
    /// Present for `ClientLeased` functions; `None` (0 bytes!) for `EnclaveOnly` Crown-Jewel stubs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphertext: Option<EncryptedBlob>,
    /// Present for `ClientLeased` functions; `None` for `EnclaveOnly` Crown-Jewel stubs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_dek: Option<WrappedDek>,
}

/// CA/Enclave-side vault storing encrypted Crown-Jewel function bodies that NEVER ship to clients.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrownJewelVault {
    pub format_version: String,
    pub bundle_id: String,
    pub original_wasm_sha256: String,
    pub created_at: String,
    pub ca_cert_fingerprint_sha256: String,
    pub crown_jewel_functions: Vec<EncryptedFunctionEntry>,
    pub crown_jewel_signatures: Vec<EncryptedSignatureEntry>,
    pub crown_jewel_edges: Vec<EncryptedEdgeEntry>,
}

impl CrownJewelVault {
    pub fn load_from_path(path: &Path) -> AegisResult<Self> {
        let content = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&content)?)
    }

    pub fn save_to_path(&self, path: &Path) -> AegisResult<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(path, serde_json::to_string_pretty(self)?)?;
        Ok(())
    }

    pub fn aad_for(&self, layer: &str, item_id: &str) -> Vec<u8> {
        format!("aegis:v1:{}:{}:{}", self.bundle_id, layer, item_id).into_bytes()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEdgeEntry {
    pub edge_id: String,
    pub ciphertext: EncryptedBlob,
    pub wrapped_dek: WrappedDek,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedSignatureEntry {
    pub sig_id: String,
    pub ciphertext: EncryptedBlob,
    pub wrapped_dek: WrappedDek,
}

/// Complete `.aegis` protected binary bundle.
/// Contains ZERO plaintext decryption keys, ZERO plaintext opcodes, ZERO plaintext edges or signatures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AegisBundle {
    pub format_version: String,
    pub bundle_id: String,
    pub created_at: String,
    pub source_language: String,
    pub original_wasm_sha256: String,
    pub ca_key_id: String,
    pub ca_cert_fingerprint_sha256: String,
    pub ca_provider_backend: String,
    pub zero_local_secrets: bool,
    pub encrypted_manifest: EncryptedManifestEntry,
    pub encrypted_functions: Vec<EncryptedFunctionEntry>,
    pub encrypted_edges: Vec<EncryptedEdgeEntry>,
    pub encrypted_signatures: Vec<EncryptedSignatureEntry>,
}

impl AegisBundle {
    pub fn load_from_path(path: &Path) -> AegisResult<Self> {
        let content = std::fs::read_to_string(path)?;
        let bundle: Self = serde_json::from_str(&content)?;
        if bundle.format_version != BUNDLE_FORMAT_VERSION {
            return Err(AegisError::Wasm(format!(
                "Unsupported .aegis format version: {}",
                bundle.format_version
            )));
        }
        Ok(bundle)
    }

    pub fn save_to_path(&self, path: &Path) -> AegisResult<()> {
        let json = serde_json::to_string_pretty(self)?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(path, json)?;
        Ok(())
    }

    /// Deterministic AAD binding each encrypted layer/item to its bundle and ID.
    pub fn aad_for(&self, layer: &str, item_id: &str) -> Vec<u8> {
        format!("aegis:v1:{}:{}:{}", self.bundle_id, layer, item_id).into_bytes()
    }

    /// Deterministic opaque edge ID for a shattered `call_indirect` table slot.
    pub fn table_edge_id(&self, table_index: u32, elem_slot: u32) -> String {
        let h = sha256_hex(
            format!("aegis:tbl:{}:{}:{}", self.bundle_id, table_index, elem_slot).as_bytes(),
        );
        format!("tbl_{}", &h[..16])
    }

    /// Computes a deterministic SHA-256 over ONLY the encrypted payload ciphertexts (Layers 0-3),
    /// excluding CA metadata and wrapped DEKs. Used to prove `rotate-ca` never modifies function bodies.
    pub fn ciphertext_layers_sha256(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.bundle_id.as_bytes());
        hasher.update(self.encrypted_manifest.ciphertext.nonce_b64.as_bytes());
        hasher.update(self.encrypted_manifest.ciphertext.ciphertext_b64.as_bytes());
        for f in &self.encrypted_functions {
            hasher.update(f.opaque_fn_id.as_bytes());
            if let Some(ct) = &f.ciphertext {
                hasher.update(ct.nonce_b64.as_bytes());
                hasher.update(ct.ciphertext_b64.as_bytes());
            } else {
                hasher.update(b"ENCLAVE_ONLY_STUB");
            }
        }
        for e in &self.encrypted_edges {
            hasher.update(e.edge_id.as_bytes());
            hasher.update(e.ciphertext.nonce_b64.as_bytes());
            hasher.update(e.ciphertext.ciphertext_b64.as_bytes());
        }
        for s in &self.encrypted_signatures {
            hasher.update(s.sig_id.as_bytes());
            hasher.update(s.ciphertext.nonce_b64.as_bytes());
            hasher.update(s.ciphertext.ciphertext_b64.as_bytes());
        }
        hex::encode(hasher.finalize())
    }

    /// Computes SHA-256 of the serialized bundle file on disk (used for runtime attestation).
    pub fn bundle_file_sha256(path: &Path) -> AegisResult<String> {
        let bytes = std::fs::read(path)?;
        Ok(sha256_hex(&bytes))
    }

    /// Collects all `(label, wrapped_dek, aad)` tuples in the bundle for CA envelope re-wrapping.
    pub fn collect_all_wrapped_deks(&self) -> Vec<(String, WrappedDek, Vec<u8>)> {
        let mut items = Vec::with_capacity(
            1 + self.encrypted_functions.len()
                + self.encrypted_edges.len()
                + self.encrypted_signatures.len(),
        );
        items.push((
            format!("manifest:{}", self.encrypted_manifest.manifest_id),
            self.encrypted_manifest.wrapped_dek.clone(),
            self.aad_for("manifest", &self.encrypted_manifest.manifest_id),
        ));
        for f in &self.encrypted_functions {
            if let Some(w) = &f.wrapped_dek {
                items.push((
                    format!("fn:{}", f.opaque_fn_id),
                    w.clone(),
                    self.aad_for("fn", &f.opaque_fn_id),
                ));
            }
        }
        for e in &self.encrypted_edges {
            items.push((
                format!("edge:{}", e.edge_id),
                e.wrapped_dek.clone(),
                self.aad_for("edge", &e.edge_id),
            ));
        }
        for s in &self.encrypted_signatures {
            items.push((
                format!("sig:{}", s.sig_id),
                s.wrapped_dek.clone(),
                self.aad_for("sig", &s.sig_id),
            ));
        }
        items
    }

    /// Applies re-wrapped DEKs returned by `rotate-ca` without touching any ciphertext bytes.
    pub fn apply_rewrapped_deks(
        &mut self,
        rewrapped: &[(String, WrappedDek)],
        new_ca_key_id: String,
        new_ca_cert_fingerprint_sha256: String,
    ) -> AegisResult<usize> {
        use std::collections::HashMap;
        let map: HashMap<&str, &WrappedDek> = rewrapped
            .iter()
            .map(|(k, v)| (k.as_str(), v))
            .collect();

        let mut updated = 0usize;
        let mkey = format!("manifest:{}", self.encrypted_manifest.manifest_id);
        if let Some(w) = map.get(mkey.as_str()) {
            self.encrypted_manifest.wrapped_dek = (*w).clone();
            updated += 1;
        } else {
            return Err(AegisError::Crypto(format!(
                "Missing rewrapped DEK for {}",
                mkey
            )));
        }
        for f in &mut self.encrypted_functions {
            if f.wrapped_dek.is_none() {
                // EnclaveOnly Crown-Jewel stub has no client wrapped_dek.
                continue;
            }
            let k = format!("fn:{}", f.opaque_fn_id);
            let w = map
                .get(k.as_str())
                .ok_or_else(|| AegisError::Crypto(format!("Missing rewrapped DEK for {}", k)))?;
            f.wrapped_dek = Some((*w).clone());
            updated += 1;
        }
        for e in &mut self.encrypted_edges {
            let k = format!("edge:{}", e.edge_id);
            let w = map
                .get(k.as_str())
                .ok_or_else(|| AegisError::Crypto(format!("Missing rewrapped DEK for {}", k)))?;
            e.wrapped_dek = (*w).clone();
            updated += 1;
        }
        for s in &mut self.encrypted_signatures {
            let k = format!("sig:{}", s.sig_id);
            let w = map
                .get(k.as_str())
                .ok_or_else(|| AegisError::Crypto(format!("Missing rewrapped DEK for {}", k)))?;
            s.wrapped_dek = (*w).clone();
            updated += 1;
        }

        self.ca_key_id = new_ca_key_id;
        self.ca_cert_fingerprint_sha256 = new_ca_cert_fingerprint_sha256;
        Ok(updated)
    }
}
