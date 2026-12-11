use std::path::PathBuf;
use std::sync::Arc;

use aegis_graph::bundle::{AegisBundle, ExecutionLocality, WrappedDek};
use aegis_graph::ca_provider::{
    build_ca_provider, generate_self_signed_ca, CaProviderConfig, CertIssueRequest, CertRole,
    RevocationStatus,
};
use aegis_graph::ca_server::{
    build_mtls_server_config, build_router, serve_listener, AuditTopologyRequest, CaServerState,
    LeaseRequest, WrappedDekItem,
};
use aegis_graph::enclave::CrownJewelEnclave;
use aegis_graph::policy::{
    compute_local_host_fingerprint, EnvironmentAttestation, PolicyEngine, PolicyRulesConfig,
    PolymorphPolicyConfig, TeePolicyConfig,
};
use aegis_graph::polymorph::polymorph_function_body;
use aegis_graph::runtime::{
    run_protected_bundle, run_protected_bundle_with_options, RuntimeExecOptions, RuntimeMtlsConfig,
};
use aegis_graph::shatter::{
    shatter_and_encrypt_wasm, shatter_and_encrypt_wasm_with_options, ShatterOptions,
};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const SAMPLE_WAT: &str = r#"
(module
  (func $validate (param i32 i32) (result i32)
    local.get 0
    i32.const 0
    i32.le_s
    if (result i32)
      i32.const 0
    else
      i32.const 1
    end)

  (func $tier_mult (param i32) (result i32)
    local.get 0
    i32.const 10000
    i32.ge_s
    if (result i32)
      i32.const 112
    else
      i32.const 100
    end)

  (func $mix_tag (param i32 i32) (result i32)
    local.get 0
    local.get 1
    i32.const 31
    i32.mul
    i32.xor
    i32.const 17
    i32.add
    i32.const 97
    i32.rem_s)

  (func (export "evaluate") (param i32 i32) (result i32)
    (local $gross i32)
    local.get 0
    local.get 1
    call $validate
    i32.eqz
    if
      i32.const -1
      return
    end
    local.get 0
    local.get 0
    call $tier_mult
    i32.mul
    i32.const 100
    i32.div_s
    local.set $gross
    local.get $gross
    local.get $gross
    local.get 1
    call $mix_tag
    i32.add)
)
"#;

async fn spawn_test_ca_with_configs(
    dir: &TempDir,
    rules: PolicyRulesConfig,
    tee: TeePolicyConfig,
    polymorph: PolymorphPolicyConfig,
) -> (
    String,
    Arc<dyn aegis_graph::ca_provider::CaProvider>,
    Arc<CrownJewelEnclave>,
    tokio::task::JoinHandle<()>,
) {
    let cfg = CaProviderConfig {
        backend: "builtin".into(),
        ca_cert_path: dir.path().join("ca.crt.pem"),
        ca_key_path: dir.path().join("ca.key.pem"),
        server_cert_path: dir.path().join("server.crt.pem"),
        server_key_path: dir.path().join("server.key.pem"),
        ..Default::default()
    };
    let ca = build_ca_provider(
        &cfg,
        &dir.path().join("ca.crl.pem"),
        &dir.path().join("revoked.json"),
    )
    .expect("build_ca_provider");

    let ca_pem = ca.public_cert_pem().await.unwrap();
    let (srv_cert, srv_key) = ca.server_tls_material().await.unwrap();
    let tls_cfg = build_mtls_server_config(&ca_pem, &srv_cert, &srv_key).unwrap();

    let policy_engine = Arc::new(PolicyEngine::with_security_configs(
        rules,
        tee,
        polymorph,
        ca.clone(),
        dir.path().join("audit.jsonl"),
    ));
    let enclave =
        Arc::new(CrownJewelEnclave::open(dir.path().join("enclave_vault"), 2_000_000).unwrap());

    let app = build_router(CaServerState {
        ca_provider: ca.clone(),
        policy_engine,
        enclave: enclave.clone(),
        require_mtls: true,
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(tls_cfg);

    let handle = tokio::spawn(async move {
        let _ = serve_listener(listener, acceptor, app).await;
    });

    (
        format!("https://127.0.0.1:{}", addr.port()),
        ca,
        enclave,
        handle,
    )
}

async fn spawn_test_ca(
    dir: &TempDir,
    rules: PolicyRulesConfig,
) -> (
    String,
    Arc<dyn aegis_graph::ca_provider::CaProvider>,
    tokio::task::JoinHandle<()>,
) {
    let (url, ca, _enc, h) = spawn_test_ca_with_configs(
        dir,
        rules,
        TeePolicyConfig::default(),
        PolymorphPolicyConfig::default(),
    )
    .await;
    (url, ca, h)
}

#[tokio::test]
async fn test_zero_secrets_jit_execution_scope_revocation_and_rotation() {
    let tmp = TempDir::new().unwrap();
    let rules = PolicyRulesConfig {
        enforce_revocation_check: true,
        strict_scope_separation: true,
        lease_ttl_seconds: 15,
        max_unwraps_per_minute: 50,
        max_unwraps_per_session: 200,
        ..Default::default()
    };

    let (ca_url, ca, server_handle) = spawn_test_ca(&tmp, rules).await;
    let ca_pem = ca.public_cert_pem().await.unwrap();

    // 1. Shatter & encrypt multi-function WAT module
    let wasm_bytes = wat::parse_str(SAMPLE_WAT).expect("parse WAT");
    let (bundle, report) =
        shatter_and_encrypt_wasm(&wasm_bytes, "wat", &ca_pem, "builtin", None)
            .await
            .expect("shatter_and_encrypt_wasm");

    assert_eq!(report.function_count, 4);
    assert_eq!(report.edge_count, 3);
    assert_eq!(report.signature_count, 4);

    let bundle_path = tmp.path().join("app.aegis");
    bundle.save_to_path(&bundle_path).unwrap();

    // Verify ZERO local plaintext secrets or export names leak into .aegis file!
    let raw_bundle_text = std::fs::read_to_string(&bundle_path).unwrap();
    assert!(!raw_bundle_text.contains("\"evaluate\""));
    assert!(!raw_bundle_text.contains("i32.mul"));
    assert!(!raw_bundle_text.contains("call @"));
    assert!(bundle.zero_local_secrets);

    // 2. Issue role=runtime and role=auditor certificates
    let runtime_cert = ca
        .issue_leaf_cert(&CertIssueRequest {
            common_name: "worker-1".into(),
            role: CertRole::Runtime,
            validity_days: 7,
            host_fingerprint: None,
            san_dns: vec![],
        })
        .await
        .unwrap();

    let auditor_cert = ca
        .issue_leaf_cert(&CertIssueRequest {
            common_name: "forensic-auditor".into(),
            role: CertRole::Auditor,
            validity_days: 7,
            host_fingerprint: None,
            san_dns: vec![],
        })
        .await
        .unwrap();

    // 3. Execute protected bundle via wasmtime JIT with role=runtime mTLS cert
    let runtime_cfg = RuntimeMtlsConfig {
        ca_url: ca_url.clone(),
        ca_cert_pem: ca_pem.clone(),
        client_cert_pem: runtime_cert.cert_pem.clone(),
        client_key_pem: runtime_cert.key_pem.clone(),
    };
    // Expected for evaluate(12000, 25):
    //   validate(12000, 25) = 1
    //   tier_mult(12000) = 112 -> gross = (12000 * 112) / 100 = 13440
    //   mix_tag(13440, 25) = ((13440 ^ (25*31)) + 17) % 97 = ((13440 ^ 775) + 17) % 97
    let expected_gross = (12000 * 112) / 100;
    let expected_tag = ((expected_gross ^ (25 * 31)) + 17) % 97;
    let expected_total = expected_gross + expected_tag;

    let exec = run_protected_bundle(
        &bundle_path,
        "evaluate",
        &["12000".into(), "25".into()],
        runtime_cfg.clone(),
    )
    .await
    .expect("JIT execution must succeed");

    assert_eq!(exec.return_values, vec![expected_total.to_string()]);
    assert_eq!(exec.functions_leased, 4);
    assert_eq!(exec.edges_leased, 3);
    assert!(exec.secure_pages_wiped >= 8);
    assert!(exec.secure_bytes_wiped > 0);

    // 4. Verify strict scope separation: role=auditor CANNOT execute via /v1/lease!
    let auditor_as_runtime = RuntimeMtlsConfig {
        ca_url: ca_url.clone(),
        ca_cert_pem: ca_pem.clone(),
        client_cert_pem: auditor_cert.cert_pem.clone(),
        client_key_pem: auditor_cert.key_pem.clone(),
    };
    let err = run_protected_bundle(
        &bundle_path,
        "evaluate",
        &["12000".into(), "25".into()],
        auditor_as_runtime,
    )
    .await
    .expect_err("Auditor cert must be denied on /v1/lease");
    assert!(
        err.to_string().contains("Scope violation") || err.to_string().contains("SCOPE_VIOLATION"),
        "Unexpected error: {}",
        err
    );

    // 5. Verify strict scope separation: role=runtime CANNOT call /v1/audit/unwrap-topology!
    aegis_graph::bundle::install_rustls_crypto_provider();
    let rt_http = reqwest::Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(ca_pem.as_bytes()).unwrap())
        .identity(
            reqwest::Identity::from_pem(
                format!("{}\n{}", runtime_cert.cert_pem, runtime_cert.key_pem).as_bytes(),
            )
            .unwrap(),
        )
        .build()
        .unwrap();

    let (host_fp, hostname, os_arch) = compute_local_host_fingerprint();
    let audit_req = AuditTopologyRequest {
        attestation: EnvironmentAttestation {
            bundle_id: bundle.bundle_id.clone(),
            bundle_sha256: AegisBundle::bundle_file_sha256(&bundle_path).unwrap(),
            original_wasm_sha256: bundle.original_wasm_sha256.clone(),
            host_fingerprint: host_fp,
            hostname,
            os_arch,
            timestamp_unix: Utc::now().timestamp(),
        },
        bundle_id: bundle.bundle_id.clone(),
        items: bundle
            .collect_all_wrapped_deks()
            .into_iter()
            .map(|(label, wrapped_dek, aad)| WrappedDekItem {
                label,
                wrapped_dek,
                aad_b64: B64.encode(aad),
            })
            .collect(),
    };
    let resp = rt_http
        .post(format!("{}/v1/audit/unwrap-topology", ca_url))
        .json(&audit_req)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 403);
    let body = resp.text().await.unwrap();
    assert!(body.contains("SCOPE_VIOLATION"));

    // 6. Live revocation immediately blocks runtime cert!
    ca.revoke_cert(&runtime_cert.serial_hex, "compromised_worker")
        .await
        .unwrap();
    assert!(matches!(
        ca.check_revocation(&runtime_cert.serial_hex).await.unwrap(),
        RevocationStatus::Revoked { .. }
    ));

    let rev_err = run_protected_bundle(
        &bundle_path,
        "evaluate",
        &["12000".into(), "25".into()],
        runtime_cfg,
    )
    .await
    .expect_err("Revoked runtime cert must be rejected immediately");
    assert!(
        rev_err.to_string().contains("REVOKED") || rev_err.to_string().contains("CERT_REVOKED"),
        "Unexpected revocation error: {}",
        rev_err
    );

    // 7. CA Rotation re-wraps all DEKs WITHOUT altering any ciphertext layer bytes!
    let ct_hash_before = bundle.ciphertext_layers_sha256();
    let (new_ca_cert_pem, new_ca_key_pem) =
        generate_self_signed_ca("Aegis-Graph Rotated CA v2", "Aegis Security").unwrap();
    let all_deks = bundle.collect_all_wrapped_deks();
    let (new_kid, new_fp, rewrapped): (String, String, Vec<(String, WrappedDek)>) =
        ca.rewrap_deks(&all_deks, &new_ca_cert_pem).await.unwrap();

    let mut rotated = bundle.clone();
    let count = rotated
        .apply_rewrapped_deks(&rewrapped, new_kid, new_fp.clone())
        .unwrap();
    assert_eq!(count, 1 + 4 + 3 + 4);
    assert_eq!(rotated.ciphertext_layers_sha256(), ct_hash_before);
    assert_ne!(
        rotated.ca_cert_fingerprint_sha256,
        bundle.ca_cert_fingerprint_sha256
    );

    // Prove old CA can no longer unwrap rotated DEKs while new CA CAN unwrap them!
    let m_aad = rotated.aad_for("manifest", &rotated.encrypted_manifest.manifest_id);
    assert!(
        ca.unwrap_dek(&rotated.encrypted_manifest.wrapped_dek, &m_aad)
            .await
            .is_err(),
        "Old CA must NOT be able to unwrap rotated bundle DEKs"
    );
    let unwrapped_by_new = aegis_graph::bundle::unwrap_dek_with_private_key_pem(
        &new_ca_key_pem,
        &rotated.encrypted_manifest.wrapped_dek,
        &m_aad,
    )
    .expect("New CA key must cleanly unwrap rotated DEKs");
    assert_eq!(unwrapped_by_new.len(), 32);

    server_handle.abort();
}

#[tokio::test]
async fn test_rate_limit_blocks_bulk_scraping() {
    let tmp = TempDir::new().unwrap();
    let rules = PolicyRulesConfig {
        max_unwraps_per_minute: 3,
        max_unwraps_per_session: 10,
        ..Default::default()
    };

    let (ca_url, ca, server_handle) = spawn_test_ca(&tmp, rules).await;
    let ca_pem = ca.public_cert_pem().await.unwrap();

    let wasm_bytes = wat::parse_str(SAMPLE_WAT).unwrap();
    let (bundle, _) = shatter_and_encrypt_wasm(&wasm_bytes, "wat", &ca_pem, "builtin", None)
        .await
        .unwrap();
    let bundle_path = tmp.path().join("rate_test.aegis");
    bundle.save_to_path(&bundle_path).unwrap();

    let rt_cert = ca
        .issue_leaf_cert(&CertIssueRequest {
            common_name: "scraper-bot".into(),
            role: CertRole::Runtime,
            validity_days: 1,
            host_fingerprint: None,
            san_dns: vec![],
        })
        .await
        .unwrap();

    // Executing 4 functions + 3 edges + 1 manifest needs 8 unwraps > limit of 3/min!
    let err = run_protected_bundle(
        &bundle_path,
        "evaluate",
        &["5000".into(), "10".into()],
        RuntimeMtlsConfig {
            ca_url,
            ca_cert_pem: ca_pem,
            client_cert_pem: rt_cert.cert_pem,
            client_key_pem: rt_cert.key_pem,
        },
    )
    .await
    .expect_err("Rate limiter must block excessive key unwraps");
    assert!(
        err.to_string().contains("RATE_LIMITED") || err.to_string().contains("rate limit"),
        "Expected rate limit error, got: {}",
        err
    );

    let _ = PathBuf::from(&bundle_path);
    server_handle.abort();
}

#[tokio::test]
async fn test_crown_jewel_enclave_zero_client_bytes_and_exfil_block() {
    let tmp = TempDir::new().unwrap();
    let (ca_url, ca, enclave, server_handle) = spawn_test_ca_with_configs(
        &tmp,
        PolicyRulesConfig::default(),
        TeePolicyConfig::default(),
        PolymorphPolicyConfig::default(),
    )
    .await;
    let ca_pem = ca.public_cert_pem().await.unwrap();

    // Shatter with auto_crown_jewels = 2 (promotes top 2 pure internal functions to Enclave-Only!)
    let wasm_bytes = wat::parse_str(SAMPLE_WAT).unwrap();
    let (bundle, vault_opt, report) = shatter_and_encrypt_wasm_with_options(
        &wasm_bytes,
        "wat",
        &ca_pem,
        "builtin",
        None,
        &ShatterOptions {
            crown_jewel_names: vec![],
            auto_crown_jewels: 2,
        },
    )
    .await
    .expect("shatter with auto crown jewels");

    assert_eq!(report.crown_jewel_functions, 2);
    assert_eq!(report.client_leased_functions, 2);
    let vault = vault_opt.expect("CrownJewelVault must be produced");
    enclave.register_vault(vault).unwrap();

    // PROVE ZERO BYTES OF CROWN-JEWEL FUNCTIONS EXIST IN CLIENT .aegis BUNDLE!
    let cj_stubs: Vec<_> = bundle
        .encrypted_functions
        .iter()
        .filter(|f| f.execution_locality == ExecutionLocality::EnclaveOnly)
        .collect();
    assert_eq!(cj_stubs.len(), 2);
    for stub in &cj_stubs {
        assert!(stub.ciphertext.is_none(), "Crown jewel MUST have 0 bytes ciphertext on client!");
        assert!(stub.wrapped_dek.is_none(), "Crown jewel MUST have no wrapped_dek on client!");
    }

    let bundle_path = tmp.path().join("crown_jewel.aegis");
    bundle.save_to_path(&bundle_path).unwrap();

    let rt_cert = ca
        .issue_leaf_cert(&CertIssueRequest {
            common_name: "cj-worker".into(),
            role: CertRole::Runtime,
            validity_days: 1,
            host_fingerprint: None,
            san_dns: vec![],
        })
        .await
        .unwrap();

    // Execute normally -> client leases 2 non-CJ funcs, dispatches 2 Crown Jewels to CA enclave!
    let exec = run_protected_bundle(
        &bundle_path,
        "evaluate",
        &["12000".into(), "25".into()],
        RuntimeMtlsConfig {
            ca_url: ca_url.clone(),
            ca_cert_pem: ca_pem.clone(),
            client_cert_pem: rt_cert.cert_pem.clone(),
            client_key_pem: rt_cert.key_pem.clone(),
        },
    )
    .await
    .expect("Split client + Crown-Jewel enclave execution must succeed");

    let expected_gross = (12000 * 112) / 100;
    let expected_tag = ((expected_gross ^ (25 * 31)) + 17) % 97;
    let expected_total = expected_gross + expected_tag;
    assert_eq!(exec.return_values, vec![expected_total.to_string()]);
    assert_eq!(exec.crown_jewel_enclave_calls, 2);
    assert!(exec.enclave_fuel_consumed > 0);
    assert!(exec.tee_sealed_leases > 0);

    // ATTACK TEST: Compromised runtime host tries to request /v1/lease for a Crown Jewel ID directly!
    aegis_graph::bundle::install_rustls_crypto_provider();
    let rt_http = reqwest::Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(ca_pem.as_bytes()).unwrap())
        .identity(
            reqwest::Identity::from_pem(
                format!("{}\n{}", rt_cert.cert_pem, rt_cert.key_pem).as_bytes(),
            )
            .unwrap(),
        )
        .build()
        .unwrap();

    let (host_fp, hostname, os_arch) = compute_local_host_fingerprint();
    let fake_lease_req = LeaseRequest {
        attestation: EnvironmentAttestation {
            bundle_id: bundle.bundle_id.clone(),
            bundle_sha256: AegisBundle::bundle_file_sha256(&bundle_path).unwrap(),
            original_wasm_sha256: bundle.original_wasm_sha256.clone(),
            host_fingerprint: host_fp,
            hostname,
            os_arch,
            timestamp_unix: Utc::now().timestamp(),
        },
        tee_quote: None,
        lease_kind: "function".into(),
        target_id: cj_stubs[0].opaque_fn_id.clone(),
        wrapped_dek: bundle.encrypted_manifest.wrapped_dek.clone(),
        aad_b64: B64.encode(bundle.aad_for("fn", &cj_stubs[0].opaque_fn_id)),
        signature_id: None,
        signature_wrapped_dek: None,
        signature_aad_b64: None,
    };
    let resp = rt_http
        .post(format!("{}/v1/lease", ca_url))
        .json(&fake_lease_req)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 403);
    assert!(resp.text().await.unwrap().contains("CROWN_JEWEL_ENCLAVE_ONLY"));

    server_handle.abort();
}

#[tokio::test]
async fn test_tee_sealing_debugger_rejection_and_polymorphic_divergence() {
    let tmp = TempDir::new().unwrap();
    let strict_tee = TeePolicyConfig {
        require_tee_attestation: true,
        require_ephemeral_seal: true,
        deny_debugger: true,
        require_core_dumps_disabled: true,
        allowed_measurements: vec!["*".into()],
    };
    let (ca_url, ca, _enclave, server_handle) = spawn_test_ca_with_configs(
        &tmp,
        PolicyRulesConfig::default(),
        strict_tee,
        PolymorphPolicyConfig {
            enable_per_lease_polymorphism: true,
        },
    )
    .await;
    let ca_pem = ca.public_cert_pem().await.unwrap();

    let wasm_bytes = wat::parse_str(SAMPLE_WAT).unwrap();
    let (bundle, _) = shatter_and_encrypt_wasm(&wasm_bytes, "wat", &ca_pem, "builtin", None)
        .await
        .unwrap();
    let bundle_path = tmp.path().join("poly_tee.aegis");
    bundle.save_to_path(&bundle_path).unwrap();

    let rt_cert = ca
        .issue_leaf_cert(&CertIssueRequest {
            common_name: "tee-worker".into(),
            role: CertRole::Runtime,
            validity_days: 1,
            host_fingerprint: None,
            san_dns: vec![],
        })
        .await
        .unwrap();

    let mtls = RuntimeMtlsConfig {
        ca_url: ca_url.clone(),
        ca_cert_pem: ca_pem.clone(),
        client_cert_pem: rt_cert.cert_pem.clone(),
        client_key_pem: rt_cert.key_pem.clone(),
    };

    // 1. Strict TEE policy must REJECT execution when --no-tee-seal is attempted!
    let no_tee_err = run_protected_bundle_with_options(
        &bundle_path,
        "evaluate",
        &["12000".into(), "25".into()],
        mtls.clone(),
        RuntimeExecOptions {
            enable_tee_sealing: false,
            ..Default::default()
        },
    )
    .await
    .expect_err("Strict TEE policy must reject unattested requests");
    assert!(no_tee_err.to_string().contains("TEE attestation quote"));

    // 2. Two polymorphic TEE-sealed runs produce identical math output BUT 100% distinct bytecode hashes!
    let run1 = run_protected_bundle_with_options(
        &bundle_path,
        "evaluate",
        &["12000".into(), "25".into()],
        mtls.clone(),
        RuntimeExecOptions::default(),
    )
    .await
    .expect("Run 1 must succeed with TEE sealing & polymorphism");

    let run2 = run_protected_bundle_with_options(
        &bundle_path,
        "evaluate",
        &["12000".into(), "25".into()],
        mtls.clone(),
        RuntimeExecOptions::default(),
    )
    .await
    .expect("Run 2 must succeed with TEE sealing & polymorphism");

    assert_eq!(run1.return_values, run2.return_values);
    assert!(run1.tee_sealed_leases >= 8);
    assert_eq!(run1.polymorphic_frames, 4);
    assert!(run1.constants_blinded > 0);
    assert!(run1.chaff_ops_injected > 0);
    assert_ne!(
        run1.unique_polymorphic_hashes, run2.unique_polymorphic_hashes,
        "Every lease must produce cryptographically distinct polymorphic bytecode hashes!"
    );

    // 3. Direct polymorph unit check: verify no overlapping hashes across two distinct seeds.
    let dummy_body = aegis_graph::bundle::FunctionBodyPayload {
        opaque_fn_id: "fn_test".into(),
        sig_id: "sig_test".into(),
        rewritten_body_wasm_b64: {
            use wasm_encoder::{Encode, Function, Instruction};
            let mut f = Function::new([]);
            f.instruction(&Instruction::LocalGet(0));
            f.instruction(&Instruction::I32Const(10000));
            f.instruction(&Instruction::I32Add);
            f.instruction(&Instruction::End);
            let mut b = Vec::new();
            f.encode(&mut b);
            B64.encode(b)
        },
        edge_slots: vec![],
        external_import_count: 0,
        indirect_call_sites: vec![],
        instruction_ir: vec![],
        uses_memory: false,
        used_globals: vec![],
        instruction_count: 4,
    };
    let dummy_sig = aegis_graph::bundle::FunctionSignaturePayload {
        sig_id: "sig_test".into(),
        opaque_fn_id: "fn_test".into(),
        params: vec![aegis_graph::bundle::WasmValType::I32],
        results: vec![aegis_graph::bundle::WasmValType::I32],
        locals: vec![],
        max_stack_depth: 2,
        export_name: None,
    };
    let p1 = polymorph_function_body(&dummy_body, &dummy_sig, [1u8; 32], 0).unwrap();
    let p2 = polymorph_function_body(&dummy_body, &dummy_sig, [2u8; 32], 0).unwrap();
    assert_ne!(p1.mutated_body_sha256, p2.mutated_body_sha256);
    assert_ne!(p1.mutated_body_sha256, p1.original_body_sha256);
    assert_eq!(p1.constants_blinded, 1);

    // 4. Active debugger detection inside TEE quote immediately rejected!
    std::env::set_var("AEGIS_SIMULATE_DEBUGGER", "1");
    let dbg_err = run_protected_bundle_with_options(
        &bundle_path,
        "evaluate",
        &["12000".into(), "25".into()],
        mtls,
        RuntimeExecOptions::default(),
    )
    .await
    .expect_err("CA policy must reject runtime host when debugger is detected");
    std::env::remove_var("AEGIS_SIMULATE_DEBUGGER");
    assert!(
        dbg_err.to_string().contains("debugger"),
        "Unexpected error: {}",
        dbg_err
    );

    server_handle.abort();
}

#[tokio::test]
async fn test_call_indirect_table_shattering_crown_jewel_and_hot_loop_cache() {
    const TABLE_AND_LOOP_WAT: &str = r#"
    (module
      (type $binop (func (param i32 i32) (result i32)))
      (table 3 funcref)
      (elem (i32.const 0) $add_op $mul_op $secret_mix)

      (func $add_op (type $binop)
        local.get 0
        local.get 1
        i32.add)

      (func $mul_op (type $binop)
        local.get 0
        local.get 1
        i32.mul)

      (func $secret_mix (type $binop)
        local.get 0
        local.get 1
        i32.const 37
        i32.mul
        i32.xor
        i32.const 19
        i32.add)

      (func (export "dispatch_loop") (param $slot i32) (param $x i32) (param $iters i32) (result i32)
        (local $acc i32)
        (local $i i32)
        local.get $x
        local.set $acc
        loop $L
          local.get $i
          local.get $iters
          i32.lt_s
          if
            local.get $acc
            local.get $i
            i32.const 1
            i32.add
            local.get $slot
            call_indirect (type $binop)
            local.set $acc
            local.get $i
            i32.const 1
            i32.add
            local.set $i
            br $L
          end
        end
        local.get $acc)
    )
    "#;

    let tmp = TempDir::new().unwrap();
    let (ca_url, ca, enclave, server_handle) = spawn_test_ca_with_configs(
        &tmp,
        PolicyRulesConfig::default(),
        TeePolicyConfig::default(),
        PolymorphPolicyConfig::default(),
    )
    .await;
    let ca_pem = ca.public_cert_pem().await.unwrap();

    let wasm_bytes = wat::parse_str(TABLE_AND_LOOP_WAT).unwrap();
    let (bundle, vault_opt, report) = shatter_and_encrypt_wasm_with_options(
        &wasm_bytes,
        "wat",
        &ca_pem,
        "builtin",
        None,
        &ShatterOptions {
            crown_jewel_names: vec![],
            auto_crown_jewels: 1, // promotes $secret_mix to Enclave-Only Crown Jewel!
        },
    )
    .await
    .unwrap();

    assert_eq!(report.indirect_table_edges, 3);
    assert_eq!(report.crown_jewel_functions, 1);
    enclave.register_vault(vault_opt.unwrap()).unwrap();

    let bundle_path = tmp.path().join("vtable.aegis");
    bundle.save_to_path(&bundle_path).unwrap();

    let rt_cert = ca
        .issue_leaf_cert(&CertIssueRequest {
            common_name: "vtable-worker".into(),
            role: CertRole::Runtime,
            validity_days: 1,
            host_fingerprint: None,
            san_dns: vec![],
        })
        .await
        .unwrap();

    let mtls = RuntimeMtlsConfig {
        ca_url,
        ca_cert_pem: ca_pem,
        client_cert_pem: rt_cert.cert_pem,
        client_key_pem: rt_cert.key_pem,
    };

    // Slot 0 ($add_op) looped 5 times with bounded lease cache (2 slots): 10 + 1 + 2 + 3 + 4 + 5 = 25
    let cached_run = run_protected_bundle_with_options(
        &bundle_path,
        "dispatch_loop",
        &["0".into(), "10".into(), "5".into()],
        mtls.clone(),
        RuntimeExecOptions {
            max_cached_frames: 2,
            ..Default::default()
        },
    )
    .await
    .expect("call_indirect slot 0 with hot-loop cache must succeed");
    assert_eq!(cached_run.return_values, vec!["25"]);
    assert_eq!(cached_run.indirect_table_dispatches, 5);
    assert_eq!(cached_run.lease_cache_hits, 4); // 1st iteration leases, next 4 hit bounded TTL cache!

    // Slot 2 ($secret_mix = Crown Jewel!) dispatched dynamically via shattered `call_indirect` into CA Enclave!
    let cj_run = run_protected_bundle_with_options(
        &bundle_path,
        "dispatch_loop",
        &["2".into(), "100".into(), "3".into()],
        mtls,
        RuntimeExecOptions::default(),
    )
    .await
    .expect("call_indirect -> Crown-Jewel Enclave dispatch must succeed");
    let mut expected = 100i32;
    for i in 1..=3 {
        expected = (expected ^ (i * 37)).wrapping_add(19);
    }
    assert_eq!(cj_run.return_values, vec![expected.to_string()]);
    assert_eq!(cj_run.indirect_table_dispatches, 3);
    assert_eq!(cj_run.crown_jewel_enclave_calls, 3);

    server_handle.abort();
}

#[tokio::test]
async fn test_wasi_preview1_shattered_execution() {
    let tmp = TempDir::new().unwrap();
    let (ca_url, ca, enclave, server_handle) = spawn_test_ca_with_configs(
        &tmp,
        PolicyRulesConfig::default(),
        TeePolicyConfig::default(),
        PolymorphPolicyConfig::default(),
    )
    .await;
    let ca_pem = ca.public_cert_pem().await.unwrap();

    let wat_path = PathBuf::from("examples/wasi_demo/audit_reporter.wat");
    let wasm_bytes = wat::parse_file(&wat_path).expect("parse WASI WAT example");
    let (bundle, vault_opt, report) = shatter_and_encrypt_wasm_with_options(
        &wasm_bytes,
        "wat",
        &ca_pem,
        "builtin",
        None,
        &ShatterOptions {
            crown_jewel_names: vec![],
            auto_crown_jewels: 1,
        },
    )
    .await
    .expect("shatter WASI module");

    assert_eq!(report.external_import_count, 1);
    assert_eq!(report.crown_jewel_functions, 1);
    enclave.register_vault(vault_opt.unwrap()).unwrap();

    let bundle_path = tmp.path().join("wasi_audit.aegis");
    bundle.save_to_path(&bundle_path).unwrap();

    // Confirm WASI plaintext string is NOT visible on disk inside .aegis!
    let raw = std::fs::read_to_string(&bundle_path).unwrap();
    assert!(!raw.contains("WASI-AEGIS"));

    let rt_cert = ca
        .issue_leaf_cert(&CertIssueRequest {
            common_name: "wasi-worker".into(),
            role: CertRole::Runtime,
            validity_days: 1,
            host_fingerprint: None,
            san_dns: vec![],
        })
        .await
        .unwrap();

    let exec = run_protected_bundle(
        &bundle_path,
        "run_wasi_audit",
        &["500".into(), "17".into()],
        RuntimeMtlsConfig {
            ca_url,
            ca_cert_pem: ca_pem,
            client_cert_pem: rt_cert.cert_pem,
            client_key_pem: rt_cert.key_pem,
        },
    )
    .await
    .expect("WASI Preview 1 shattered execution must succeed");

    let expected = 500 + (((500 ^ (17 * 73)) + 41) & 4095) % 197;
    assert_eq!(exec.return_values, vec![expected.to_string()]);
    assert!(exec.wasi_stdout.contains("[WASI-AEGIS] Confidential enclave audit banner"));
    assert_eq!(exec.crown_jewel_enclave_calls, 1);

    server_handle.abort();
}

#[test]
fn test_commercial_license_keygen_issue_verify_and_tamper_reject() {
    use aegis_graph::license::{
        generate_vendor_license_keypair, issue_commercial_license, verify_commercial_license,
        LicenseTier,
    };

    let (vendor_priv, vendor_pub) = generate_vendor_license_keypair().unwrap();
    let (token, issued) = issue_commercial_license(
        &vendor_priv,
        "Acme Financial Corp".into(),
        "secops@acme.example".into(),
        LicenseTier::Enterprise,
        0,
        365,
    )
    .unwrap();

    // 1. Valid signed token verifies offline cleanly
    let verified = verify_commercial_license(&token, &vendor_pub).unwrap();
    assert_eq!(verified.license_id, issued.license_id);
    assert_eq!(verified.licensee_org, "Acme Financial Corp");
    assert_eq!(verified.tier, LicenseTier::Enterprise);

    // 2. Tampering with payload bytes MUST fail cryptographic verification!
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let mut tampered_payload = parts[1].as_bytes().to_vec();
    tampered_payload[4] = if tampered_payload[4] == b'A' { b'B' } else { b'A' };
    let tampered_token = format!(
        "{}.{}.{}",
        parts[0],
        String::from_utf8(tampered_payload).unwrap(),
        parts[2]
    );
    assert!(
        verify_commercial_license(&tampered_token, &vendor_pub).is_err(),
        "Tampered license payload must be rejected!"
    );

    // 3. Verifying against a different vendor public key MUST fail!
    let (_, other_pub) = generate_vendor_license_keypair().unwrap();
    assert!(
        verify_commercial_license(&token, &other_pub).is_err(),
        "Token signed by wrong vendor key must be rejected!"
    );
}
