use std::path::{Path, PathBuf};
use std::process::Command;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use aegis_graph::bundle::{parse_x509_cert_pem, AegisBundle};
use aegis_graph::ca_provider::{
    build_ca_provider, extract_client_identity, CertIssueRequest, CertRole,
};
use aegis_graph::ca_server::{
    run_ca_server, EnclaveRegisterResponse, RevokeRequest, RevokeResponse, RewrapRequest,
    RewrapResponse, WrappedDekItem,
};
use aegis_graph::license::{
    generate_vendor_license_keypair, issue_commercial_license, log_active_license_notice,
    verify_commercial_license, LicenseTier,
};
use aegis_graph::policy::AegisPolicyFile;
use aegis_graph::runtime::{
    run_protected_bundle_with_options, RuntimeExecOptions, RuntimeMtlsConfig,
};
use aegis_graph::shatter::{
    load_or_compile_to_wasm, select_python_binary, shatter_and_encrypt_wasm_with_options,
    ShatterOptions,
};
use aegis_graph::{AegisError, AegisResult};

#[derive(Parser, Debug)]
#[command(
    name = "aegis",
    version,
    about = "Aegis-Graph: Universal Wasm Code Protection & CA-Gated AI Forensic Reconstruction"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the mTLS X.509 CA & Policy Enforcement server
    CaServer {
        /// Path to declarative aegis.policy.toml
        #[arg(long, default_value = "aegis.policy.toml")]
        policy: PathBuf,
        /// Optional bind address override (e.g. 127.0.0.1:8443)
        #[arg(long)]
        bind: Option<String>,
    },

    /// Issue a CA-signed X.509 client certificate bound to a specific role (runtime | auditor | admin)
    IssueCert {
        /// Path to declarative aegis.policy.toml
        #[arg(long, default_value = "aegis.policy.toml")]
        policy: PathBuf,
        /// Role claim embedded in X.509 SAN URI & OU (runtime | auditor | admin)
        #[arg(long)]
        role: String,
        /// Subject Common Name (CN)
        #[arg(long)]
        cn: String,
        /// Output PEM path for signed client certificate
        #[arg(long)]
        out_cert: PathBuf,
        /// Output PEM path for client private key
        #[arg(long)]
        out_key: PathBuf,
        /// Validity period in days
        #[arg(long, default_value_t = 30)]
        validity_days: u32,
        /// Optional host fingerprint URI SAN binding
        #[arg(long)]
        host_fp: Option<String>,
    },

    /// Compile (if source) and shatter/encrypt a module into a zero-local-secrets .aegis bundle
    Protect {
        /// Input module (.wasm, .wat, .rs, .c, .cpp, .go, .py, .ts)
        #[arg(long, short = 'i')]
        input: PathBuf,
        /// Output .aegis protected bundle path
        #[arg(long, short = 'o')]
        output: PathBuf,
        /// Path to CA public X.509 certificate PEM used to wrap ephemeral DEKs (no private key needed)
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        /// Path to declarative aegis.policy.toml (used if --ca-cert is omitted or for enclave vault dir)
        #[arg(long, default_value = "aegis.policy.toml")]
        policy: PathBuf,
        /// Comma-separated Crown-Jewel functions to strip from client bundle (0 bytes on client; CA Enclave-Only)
        #[arg(long, default_value = "")]
        crown_jewels: String,
        /// Auto-promote top N highest IP-density pure internal functions to Enclave-Only Crown Jewels
        #[arg(long, default_value_t = 0)]
        auto_crown_jewels: usize,
        /// Optional CA server URL to register the Crown-Jewel Enclave Vault live via mTLS
        #[arg(long)]
        ca_url: Option<String>,
        /// Auditor/Admin client cert PEM for live enclave vault registration
        #[arg(long)]
        client_cert: Option<PathBuf>,
        /// Auditor/Admin client key PEM for live enclave vault registration
        #[arg(long)]
        client_key: Option<PathBuf>,
        /// Optional explicit file path to write the CA-only Crown-Jewel vault JSON
        #[arg(long)]
        enclave_vault_out: Option<PathBuf>,
    },

    /// Rotate CA/KMS wrapping on an .aegis bundle WITHOUT re-encrypting function bodies
    RotateCa {
        /// Path to existing .aegis bundle
        #[arg(long)]
        bundle: PathBuf,
        /// Path to new CA X.509 certificate PEM
        #[arg(long)]
        new_cert: PathBuf,
        /// Optional output path (overwrites --bundle in place if omitted)
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
        /// Optional live CA server URL for online mTLS re-wrapping (if omitted, uses local CaProvider)
        #[arg(long)]
        ca_url: Option<String>,
        /// CA root certificate PEM for mTLS verification
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        /// Auditor/Admin client certificate PEM for mTLS re-wrapping
        #[arg(long)]
        client_cert: Option<PathBuf>,
        /// Auditor/Admin client private key PEM for mTLS re-wrapping
        #[arg(long)]
        client_key: Option<PathBuf>,
        /// Policy file used in local provider mode
        #[arg(long, default_value = "aegis.policy.toml")]
        policy: PathBuf,
    },

    /// Revoke an issued X.509 client certificate live (updates CRL & OCSP immediately)
    RevokeCert {
        /// Hex serial number of certificate to revoke (optional if --cert is given)
        #[arg(long)]
        serial: Option<String>,
        /// Path to certificate PEM to extract serial from automatically
        #[arg(long)]
        cert: Option<PathBuf>,
        /// Revocation reason
        #[arg(long, default_value = "key_compromise")]
        reason: String,
        /// Optional live CA server URL for live mTLS revocation
        #[arg(long)]
        ca_url: Option<String>,
        /// CA root certificate PEM for mTLS verification
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        /// Auditor/Admin client certificate PEM
        #[arg(long)]
        client_cert: Option<PathBuf>,
        /// Auditor/Admin client private key PEM
        #[arg(long)]
        client_key: Option<PathBuf>,
        /// Policy file used in local provider mode
        #[arg(long, default_value = "aegis.policy.toml")]
        policy: PathBuf,
    },

    /// Execute a protected .aegis bundle via wasmtime JIT with mTLS CA leases & memory wiping
    Run {
        /// Path to .aegis protected bundle
        #[arg(long)]
        bundle: PathBuf,
        /// Exported function name to execute
        #[arg(long)]
        func: String,
        /// Comma-separated numeric arguments (e.g. 1000,25 or -99999,500)
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        args: String,
        /// Live mTLS CA server URL (e.g. https://127.0.0.1:8443)
        #[arg(long)]
        ca_url: String,
        /// CA root certificate PEM
        #[arg(long)]
        ca_cert: PathBuf,
        /// Runtime client certificate PEM (must carry role=runtime)
        #[arg(long)]
        client_cert: PathBuf,
        /// Runtime client private key PEM
        #[arg(long)]
        client_key: PathBuf,
        /// Bounded hot-loop TTL frame cache capacity (0 = strict per-call wipe)
        #[arg(long, default_value_t = 0)]
        lease_cache: usize,
        /// Disable per-lease polymorphic bytecode mutation (for A/B benchmarking)
        #[arg(long, default_value_t = false)]
        no_polymorph: bool,
        /// Disable signed TEE attestation quote & ephemeral lease sealing
        #[arg(long, default_value_t = false)]
        no_tee_seal: bool,
    },

    /// Run CA-gated AI graph relinking and semantic decompilation (requires role=auditor mTLS cert)
    Recover {
        /// Path to .aegis protected bundle
        #[arg(long)]
        bundle: PathBuf,
        /// Output directory for relinked call graph, lifted source code, and audit report
        #[arg(long, short = 'o', default_value = "./recovered_output")]
        output_dir: PathBuf,
        /// Live mTLS CA server URL (omit or pass --offline to test cryptographic offline denial)
        #[arg(long)]
        ca_url: Option<String>,
        /// CA root certificate PEM
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        /// Auditor client certificate PEM (must carry role=auditor)
        #[arg(long)]
        client_cert: Option<PathBuf>,
        /// Auditor client private key PEM
        #[arg(long)]
        client_key: Option<PathBuf>,
        /// Target source language for semantic lifting (rust | c | python | typescript)
        #[arg(long, default_value = "rust")]
        target_lang: String,
        /// Explicitly attempt offline recovery without CA (demonstrates cryptographic denial)
        #[arg(long, default_value_t = false)]
        offline: bool,
    },

    /// Manage offline-verifiable ECDSA P-256 commercial licenses (keygen | issue | verify)
    License {
        #[command(subcommand)]
        action: LicenseAction,
    },
}

#[derive(Subcommand, Debug)]
enum LicenseAction {
    /// Generate a vendor ECDSA P-256 master keypair for signing commercial licenses
    Keygen {
        #[arg(long)]
        out_priv: PathBuf,
        #[arg(long)]
        out_pub: PathBuf,
    },
    /// Issue a signed offline-verifiable commercial license token for a paying customer
    Issue {
        #[arg(long)]
        signing_key: PathBuf,
        #[arg(long)]
        org: String,
        #[arg(long)]
        email: String,
        /// pro | enterprise | oem
        #[arg(long, default_value = "enterprise")]
        tier: String,
        /// Max runtime hosts (0 = unlimited)
        #[arg(long, default_value_t = 0)]
        max_hosts: u32,
        #[arg(long, default_value_t = 365)]
        days: u32,
    },
    /// Verify a signed AEGIS-LIC-V1 commercial license token offline
    Verify {
        #[arg(long)]
        token: String,
        #[arg(long)]
        pub_key: PathBuf,
    },
}

fn build_mtls_reqwest_client(
    ca_cert_pem: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
) -> AegisResult<reqwest::Client> {
    aegis_graph::bundle::install_rustls_crypto_provider();
    let ca_cert = reqwest::Certificate::from_pem(ca_cert_pem.as_bytes())
        .map_err(|e| AegisError::CaProvider(format!("Invalid CA cert PEM: {}", e)))?;
    let combined = Zeroizing::new(format!(
        "{}\n{}",
        client_cert_pem.trim(),
        client_key_pem.trim()
    ));
    let identity = reqwest::Identity::from_pem(combined.as_bytes())
        .map_err(|e| AegisError::CaProvider(format!("Invalid client identity PEM: {}", e)))?;

    reqwest::Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(ca_cert)
        .identity(identity)
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|e| AegisError::CaProvider(format!("Failed to build mTLS HTTP client: {}", e)))
}

fn extract_serial_from_cert_path(cert_path: &Path) -> AegisResult<String> {
    let pem = std::fs::read_to_string(cert_path)?;
    let (der, _, _) = parse_x509_cert_pem(&pem)?;
    let id = extract_client_identity(&der)?;
    Ok(id.serial_hex)
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    if let Err(err) = run(cli).await {
        eprintln!("ERROR [aegis]: {}", err);
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> AegisResult<()> {
    match cli.command {
        Commands::CaServer { policy, bind } => {
            log_active_license_notice();
            let policy_file = AegisPolicyFile::load(&policy)?;
            let ca_provider = build_ca_provider(
                &policy_file.ca_provider,
                &policy_file.server.crl_path,
                &policy_file.server.revoked_db_path,
            )?;
            run_ca_server(policy_file, ca_provider, bind).await
        }

        Commands::IssueCert {
            policy,
            role,
            cn,
            out_cert,
            out_key,
            validity_days,
            host_fp,
        } => {
            let parsed_role = CertRole::parse(&role)?;
            let policy_file = AegisPolicyFile::load(&policy)?;
            let ca_provider = build_ca_provider(
                &policy_file.ca_provider,
                &policy_file.server.crl_path,
                &policy_file.server.revoked_db_path,
            )?;

            let issued = ca_provider
                .issue_leaf_cert(&CertIssueRequest {
                    common_name: cn,
                    role: parsed_role,
                    validity_days,
                    host_fingerprint: host_fp,
                    san_dns: Vec::new(),
                })
                .await?;

            for p in [&out_cert, &out_key] {
                if let Some(parent) = p.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
            }
            std::fs::write(&out_cert, &issued.cert_pem)?;
            std::fs::write(&out_key, &issued.key_pem)?;

            println!("Issued X.509 Client Certificate:");
            println!("  common_name : {}", issued.common_name);
            println!("  role        : {} ({})", issued.role, issued.role.san_uri());
            println!("  serial_hex  : {}", issued.serial_hex);
            println!("  cert_path   : {}", out_cert.display());
            println!("  key_path    : {}", out_key.display());
            println!("  valid_until : {}", issued.not_after);
            Ok(())
        }

        Commands::Protect {
            input,
            output,
            ca_cert,
            policy,
            crown_jewels,
            auto_crown_jewels,
            ca_url,
            client_cert,
            client_key,
            enclave_vault_out,
        } => {
            let (wasm_bytes, source_lang) = load_or_compile_to_wasm(&input)?;

            let (ca_cert_pem, backend_name, remote_provider) = if let Some(ref cert_path) = ca_cert
            {
                let pem = std::fs::read_to_string(cert_path)?;
                (pem, "x509_public_cert".to_string(), None)
            } else {
                let policy_file = AegisPolicyFile::load(&policy)?;
                let provider = build_ca_provider(
                    &policy_file.ca_provider,
                    &policy_file.server.crl_path,
                    &policy_file.server.revoked_db_path,
                )?;
                let pem = provider.public_cert_pem().await?;
                let backend = provider.provider_name().to_string();
                let use_remote = matches!(backend.as_str(), "vault" | "aws_kms");
                (
                    pem,
                    backend,
                    if use_remote { Some(provider) } else { None },
                )
            };

            let cj_names: Vec<String> = crown_jewels
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();

            let (bundle, enclave_vault, report) = shatter_and_encrypt_wasm_with_options(
                &wasm_bytes,
                &source_lang,
                &ca_cert_pem,
                &backend_name,
                remote_provider.as_deref(),
                &ShatterOptions {
                    crown_jewel_names: cj_names,
                    auto_crown_jewels,
                },
            )
            .await?;

            bundle.save_to_path(&output)?;

            // Store or register Crown-Jewel Enclave Vault ONLY on the CA/enclave side!
            let mut vault_destination = String::from("none");
            if let Some(vault) = enclave_vault {
                if let Some(url) = ca_url {
                    let c_pem = std::fs::read_to_string(client_cert.ok_or_else(|| {
                        AegisError::Config(
                            "--client-cert required when registering enclave vault via --ca-url"
                                .into(),
                        )
                    })?)?;
                    let k_pem = std::fs::read_to_string(client_key.ok_or_else(|| {
                        AegisError::Config(
                            "--client-key required when registering enclave vault via --ca-url"
                                .into(),
                        )
                    })?)?;
                    let http = build_mtls_reqwest_client(&ca_cert_pem, &c_pem, &k_pem)?;
                    let endpoint = format!("{}/v1/enclave/register", url.trim_end_matches('/'));
                    let resp = http.post(&endpoint).json(&vault).send().await.map_err(|e| {
                        AegisError::Enclave(format!("mTLS /v1/enclave/register failed: {}", e))
                    })?;
                    if !resp.status().is_success() {
                        let status = resp.status();
                        let text = resp.text().await.unwrap_or_default();
                        return Err(AegisError::PolicyDenied(format!(
                            "CA rejected /v1/enclave/register ({}): {}",
                            status, text
                        )));
                    }
                    let reg: EnclaveRegisterResponse = resp.json().await.map_err(|e| {
                        AegisError::Enclave(format!("Invalid enclave register response: {}", e))
                    })?;
                    vault_destination = format!(
                        "registered live on CA ({} crown jewels)",
                        reg.registered_crown_jewels
                    );
                } else {
                    let vpath = if let Some(explicit) = enclave_vault_out {
                        explicit
                    } else if let Ok(pf) = AegisPolicyFile::load(&policy) {
                        pf.enclave
                            .vault_dir
                            .join(format!("{}.enclave.json", vault.bundle_id))
                    } else {
                        PathBuf::from(format!(
                            "./ca_state/enclave_vault/{}.enclave.json",
                            vault.bundle_id
                        ))
                    };
                    vault.save_to_path(&vpath)?;
                    vault_destination = vpath.display().to_string();
                }
            }

            println!("Protected binary written to {}", output.display());
            println!("  bundle_id                : {}", report.bundle_id);
            println!("  source_language          : {}", report.source_language);
            println!("  original_wasm_sha256     : {}", report.original_wasm_sha256);
            println!("  ciphertext_layers_sha256 : {}", report.ciphertext_layers_sha256);
            println!("  ca_cert_fingerprint      : {}", report.ca_cert_fingerprint_sha256);
            println!("  layer1_functions         : {} (client_leased={}, crown_jewels_enclave_only={})", report.function_count, report.client_leased_functions, report.crown_jewel_functions);
            println!("  layer2_call_edges        : {} (indirect_table_slots={})", report.edge_count, report.indirect_table_edges);
            println!("  layer3_signatures        : {}", report.signature_count);
            println!("  external_wasi_imports    : {}", report.external_import_count);
            println!("  enclave_vault            : {}", vault_destination);
            println!("  exports (encrypted)      : {:?}", report.export_names);
            println!("  zero_local_secrets       : true (all ephemeral DEKs zeroized)");
            Ok(())
        }

        Commands::RotateCa {
            bundle: bundle_path,
            new_cert,
            output,
            ca_url,
            ca_cert,
            client_cert,
            client_key,
            policy,
        } => {
            let mut bundle = AegisBundle::load_from_path(&bundle_path)?;
            let before_ct_hash = bundle.ciphertext_layers_sha256();
            let old_ca_fp = bundle.ca_cert_fingerprint_sha256.clone();
            let new_ca_cert_pem = std::fs::read_to_string(&new_cert)?;
            let all_deks = bundle.collect_all_wrapped_deks();

            let (new_key_id, new_fp, rewrapped) = if let Some(url) = ca_url {
                let ca_pem = std::fs::read_to_string(ca_cert.ok_or_else(|| {
                    AegisError::Config("--ca-cert required when --ca-url is set".into())
                })?)?;
                let c_pem = std::fs::read_to_string(client_cert.ok_or_else(|| {
                    AegisError::Config("--client-cert required when --ca-url is set".into())
                })?)?;
                let k_pem = std::fs::read_to_string(client_key.ok_or_else(|| {
                    AegisError::Config("--client-key required when --ca-url is set".into())
                })?)?;

                let http = build_mtls_reqwest_client(&ca_pem, &c_pem, &k_pem)?;
                let req = RewrapRequest {
                    bundle_id: bundle.bundle_id.clone(),
                    new_ca_cert_pem: new_ca_cert_pem.clone(),
                    items: all_deks
                        .iter()
                        .map(|(label, wrapped, aad)| WrappedDekItem {
                            label: label.clone(),
                            wrapped_dek: wrapped.clone(),
                            aad_b64: B64.encode(aad),
                        })
                        .collect(),
                };
                let endpoint = format!("{}/v1/rewrap", url.trim_end_matches('/'));
                let resp = http
                    .post(&endpoint)
                    .json(&req)
                    .send()
                    .await
                    .map_err(|e| AegisError::CaProvider(format!("mTLS /v1/rewrap failed: {}", e)))?;
                if !resp.status().is_success() {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    return Err(AegisError::PolicyDenied(format!(
                        "CA rejected /v1/rewrap ({}): {}",
                        status, body
                    )));
                }
                let parsed: RewrapResponse = resp
                    .json()
                    .await
                    .map_err(|e| AegisError::CaProvider(format!("Invalid rewrap JSON: {}", e)))?;
                (
                    parsed.new_ca_key_id,
                    parsed.new_ca_cert_fingerprint_sha256,
                    parsed.rewrapped_items,
                )
            } else {
                let policy_file = AegisPolicyFile::load(&policy)?;
                let ca_provider = build_ca_provider(
                    &policy_file.ca_provider,
                    &policy_file.server.crl_path,
                    &policy_file.server.revoked_db_path,
                )?;
                ca_provider.rewrap_deks(&all_deks, &new_ca_cert_pem).await?
            };

            let updated_count =
                bundle.apply_rewrapped_deks(&rewrapped, new_key_id, new_fp.clone())?;
            let after_ct_hash = bundle.ciphertext_layers_sha256();
            if before_ct_hash != after_ct_hash {
                return Err(AegisError::Crypto(
                    "Invariant violation: ciphertext layers changed during CA rotation!".into(),
                ));
            }

            let out_path = output.unwrap_or(bundle_path);
            bundle.save_to_path(&out_path)?;

            println!("Rotated CA envelope on {}", out_path.display());
            println!("  deks_rewrapped           : {}", updated_count);
            println!("  old_ca_fingerprint       : {}", old_ca_fp);
            println!("  new_ca_fingerprint       : {}", new_fp);
            println!("  ciphertext_layers_sha256 : {} (UNCHANGED - zero bodies re-encrypted)", after_ct_hash);
            Ok(())
        }

        Commands::RevokeCert {
            serial,
            cert,
            reason,
            ca_url,
            ca_cert,
            client_cert,
            client_key,
            policy,
        } => {
            let serial_hex = match (serial, cert) {
                (Some(s), _) => s,
                (None, Some(c_path)) => extract_serial_from_cert_path(&c_path)?,
                (None, None) => {
                    return Err(AegisError::Config(
                        "Provide either --serial <hex> or --cert <path> to revoke".into(),
                    ))
                }
            };

            if let Some(url) = ca_url {
                let ca_pem = std::fs::read_to_string(ca_cert.ok_or_else(|| {
                    AegisError::Config("--ca-cert required when --ca-url is set".into())
                })?)?;
                let c_pem = std::fs::read_to_string(client_cert.ok_or_else(|| {
                    AegisError::Config("--client-cert required when --ca-url is set".into())
                })?)?;
                let k_pem = std::fs::read_to_string(client_key.ok_or_else(|| {
                    AegisError::Config("--client-key required when --ca-url is set".into())
                })?)?;
                let http = build_mtls_reqwest_client(&ca_pem, &c_pem, &k_pem)?;
                let endpoint = format!("{}/v1/revoke", url.trim_end_matches('/'));
                let resp = http
                    .post(&endpoint)
                    .json(&RevokeRequest {
                        serial_hex: serial_hex.clone(),
                        reason: reason.clone(),
                    })
                    .send()
                    .await
                    .map_err(|e| AegisError::CaProvider(format!("mTLS /v1/revoke failed: {}", e)))?;
                if !resp.status().is_success() {
                    let status = resp.status();
                    let body = resp.text().await.unwrap_or_default();
                    return Err(AegisError::PolicyDenied(format!(
                        "CA rejected /v1/revoke ({}): {}",
                        status, body
                    )));
                }
                let rev: RevokeResponse = resp
                    .json()
                    .await
                    .map_err(|e| AegisError::CaProvider(format!("Invalid revoke JSON: {}", e)))?;
                println!("Revoked certificate LIVE on CA server:");
                println!("  serial_hex  : {}", rev.revoked.serial_hex);
                println!("  revoked_at  : {}", rev.revoked.revoked_at.to_rfc3339());
                println!("  reason      : {}", rev.revoked.reason);
                println!("  crl_updated : {}", rev.crl_updated);
            } else {
                let policy_file = AegisPolicyFile::load(&policy)?;
                let ca_provider = build_ca_provider(
                    &policy_file.ca_provider,
                    &policy_file.server.crl_path,
                    &policy_file.server.revoked_db_path,
                )?;
                let rec = ca_provider.revoke_cert(&serial_hex, &reason).await?;
                println!("Revoked certificate in local CA CRL:");
                println!("  serial_hex : {}", rec.serial_hex);
                println!("  revoked_at : {}", rec.revoked_at.to_rfc3339());
                println!("  reason     : {}", rec.reason);
            }
            Ok(())
        }

        Commands::Run {
            bundle,
            func,
            args,
            ca_url,
            ca_cert,
            client_cert,
            client_key,
            lease_cache,
            no_polymorph,
            no_tee_seal,
        } => {
            let parsed_args: Vec<String> = if args.trim().is_empty() {
                Vec::new()
            } else {
                args.split(',').map(|s| s.trim().to_string()).collect()
            };

            let mtls_cfg = RuntimeMtlsConfig {
                ca_url,
                ca_cert_pem: std::fs::read_to_string(&ca_cert)?,
                client_cert_pem: std::fs::read_to_string(&client_cert)?,
                client_key_pem: std::fs::read_to_string(&client_key)?,
            };

            let exec = run_protected_bundle_with_options(
                &bundle,
                &func,
                &parsed_args,
                mtls_cfg,
                RuntimeExecOptions {
                    max_cached_frames: lease_cache,
                    enable_polymorphism: !no_polymorph,
                    enable_tee_sealing: !no_tee_seal,
                    simulate_debugger: false,
                },
            )
            .await?;

            if !exec.wasi_stdout.is_empty() {
                print!("{}", exec.wasi_stdout);
            }
            println!("Aegis JIT Execution Succeeded:");
            println!("  export                    : {}", exec.export_name);
            println!("  result                    : {:?}", exec.return_values);
            println!("  functions_leased          : {}", exec.functions_leased);
            println!("  edges_leased              : {}", exec.edges_leased);
            println!("  indirect_table_dispatches : {}", exec.indirect_table_dispatches);
            println!("  crown_jewel_enclave_calls : {} (fuel={})", exec.crown_jewel_enclave_calls, exec.enclave_fuel_consumed);
            println!("  tee_sealed_leases         : {}", exec.tee_sealed_leases);
            println!("  polymorphic_frames        : {} (constants_blinded={}, chaff_ops={})", exec.polymorphic_frames, exec.constants_blinded, exec.chaff_ops_injected);
            println!("  lease_cache_hits          : {}", exec.lease_cache_hits);
            println!("  exec_duration_ms          : {:.2}", exec.exec_duration_ms);
            println!("  secure_pages_wiped        : {}", exec.secure_pages_wiped);
            println!("  secure_bytes_wiped        : {} bytes", exec.secure_bytes_wiped);
            Ok(())
        }

        Commands::Recover {
            bundle,
            output_dir,
            ca_url,
            ca_cert,
            client_cert,
            client_key,
            target_lang,
            offline,
        } => {
            let python_bin = select_python_binary();
            let relinker_script = PathBuf::from("ai_engine/graph_relinker.py");
            let lifter_script = PathBuf::from("ai_engine/semantic_lifter.py");

            if !relinker_script.exists() || !lifter_script.exists() {
                return Err(AegisError::Config(
                    "Cannot locate ai_engine/graph_relinker.py or ai_engine/semantic_lifter.py"
                        .into(),
                ));
            }

            std::fs::create_dir_all(&output_dir)?;
            let topology_json = output_dir.join("relinked_topology.json");

            let mut cmd = Command::new(&python_bin);
            cmd.arg(&relinker_script)
                .arg("--bundle")
                .arg(&bundle)
                .arg("--output")
                .arg(&topology_json);

            if offline {
                cmd.arg("--offline");
            }
            if let Some(u) = &ca_url {
                cmd.arg("--ca-url").arg(u);
            }
            if let Some(c) = &ca_cert {
                cmd.arg("--ca-cert").arg(c);
            }
            if let Some(cc) = &client_cert {
                cmd.arg("--client-cert").arg(cc);
            }
            if let Some(ck) = &client_key {
                cmd.arg("--client-key").arg(ck);
            }

            let status = cmd.status().map_err(|e| {
                AegisError::Runtime(format!("Failed to launch graph_relinker.py: {}", e))
            })?;
            if !status.success() {
                return Err(AegisError::PolicyDenied(
                    "CA-gated graph relinking denied (offline or unauthorized certificate)".into(),
                ));
            }

            let lift_status = Command::new(&python_bin)
                .arg(&lifter_script)
                .arg("--topology")
                .arg(&topology_json)
                .arg("--output-dir")
                .arg(&output_dir)
                .arg("--target-lang")
                .arg(&target_lang)
                .status()
                .map_err(|e| {
                    AegisError::Runtime(format!("Failed to launch semantic_lifter.py: {}", e))
                })?;

            if !lift_status.success() {
                return Err(AegisError::Runtime(
                    "AI semantic lifting step failed".into(),
                ));
            }

            println!(
                "Authorized CA AI Forensic Recovery complete -> {}",
                output_dir.display()
            );
            Ok(())
        }

        Commands::License { action } => match action {
            LicenseAction::Keygen { out_priv, out_pub } => {
                let (priv_pem, pub_pem) = generate_vendor_license_keypair()?;
                for p in [&out_priv, &out_pub] {
                    if let Some(parent) = p.parent() {
                        if !parent.as_os_str().is_empty() {
                            std::fs::create_dir_all(parent)?;
                        }
                    }
                }
                std::fs::write(&out_priv, priv_pem)?;
                std::fs::write(&out_pub, pub_pem)?;
                println!("Generated Aegis-Graph Vendor License Signing Keypair:");
                println!("  private_key (KEEP SECRET) : {}", out_priv.display());
                println!("  public_key (distribute)   : {}", out_pub.display());
                Ok(())
            }
            LicenseAction::Issue {
                signing_key,
                org,
                email,
                tier,
                max_hosts,
                days,
            } => {
                let parsed_tier = LicenseTier::parse(&tier)?;
                let priv_pem = std::fs::read_to_string(&signing_key)?;
                let (token, claims) =
                    issue_commercial_license(&priv_pem, org, email, parsed_tier, max_hosts, days)?;
                println!("Issued Signed Aegis-Graph Commercial License:");
                println!("  license_id  : {}", claims.license_id);
                println!("  licensee    : {} <{}>", claims.licensee_org, claims.licensee_email);
                println!("  tier        : {}", claims.tier.as_str());
                println!("  max_hosts   : {}", if claims.max_runtime_hosts == 0 { "unlimited".to_string() } else { claims.max_runtime_hosts.to_string() });
                println!("  expires_at  : {}", claims.expires_at);
                println!("  token       : {}", token);
                Ok(())
            }
            LicenseAction::Verify { token, pub_key } => {
                let pub_pem = std::fs::read_to_string(&pub_key)?;
                let claims = verify_commercial_license(&token, &pub_pem)?;
                println!("Commercial License VERIFIED:");
                println!("  license_id  : {}", claims.license_id);
                println!("  licensee    : {} <{}>", claims.licensee_org, claims.licensee_email);
                println!("  tier        : {}", claims.tier.as_str());
                println!("  max_hosts   : {}", if claims.max_runtime_hosts == 0 { "unlimited".to_string() } else { claims.max_runtime_hosts.to_string() });
                println!("  expires_at  : {}", claims.expires_at);
                println!("  features    : {:?}", claims.features);
                Ok(())
            }
        },
    }
}
