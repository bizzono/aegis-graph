use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rand::RngCore;
use uuid::Uuid;
use wasm_encoder::{
    BlockType as EncBlockType, Encode, Function as EncFunction, Instruction as EncInstr,
    MemArg as EncMemArg,
};
use wasmparser::{CompositeInnerType, ElementItems, ElementKind, ExternalKind, Operator, Parser, Payload};
use zeroize::Zeroizing;

use crate::bundle::{
    aes_gcm_encrypt, generate_ephemeral_dek, parse_x509_cert_pem, sha256_hex,
    wrap_dek_with_cert_pem, AegisBundle, CallEdgePayload, CrownJewelVault, DataSegmentSpec,
    EncryptedEdgeEntry, EncryptedFunctionEntry, EncryptedManifestEntry, EncryptedSignatureEntry,
    ExecutionLocality, ExportRecord, ExternalImportSpec, FunctionBodyPayload,
    FunctionSignaturePayload, GlobalSpec, IndirectCallSiteSpec, MemorySpec, ModuleManifestPayload,
    WasmValType, WrappedDek, BUNDLE_FORMAT_VERSION,
};
use crate::ca_provider::CaProvider;
use crate::{AegisError, AegisResult};

/// Controls advanced shattering features (Crown-Jewel remote enclave stripping & auto-selection).
#[derive(Debug, Clone, Default)]
pub struct ShatterOptions {
    /// Explicit function names (export or debug names) to strip from client `.aegis` and confine to CA Enclave.
    pub crown_jewel_names: Vec<String>,
    /// Automatically promote the top `N` highest IP-density pure internal functions to Enclave-Only Crown Jewels.
    pub auto_crown_jewels: usize,
}

/// Outcome metadata returned after shattering and encrypting a module into `.aegis`.
#[derive(Debug, Clone)]
pub struct ProtectReport {
    pub bundle_id: String,
    pub source_language: String,
    pub original_wasm_sha256: String,
    pub bundle_sha256: String,
    pub ciphertext_layers_sha256: String,
    pub function_count: usize,
    pub client_leased_functions: usize,
    pub crown_jewel_functions: usize,
    pub crown_jewel_ids: Vec<String>,
    pub edge_count: usize,
    pub indirect_table_edges: usize,
    pub external_import_count: usize,
    pub signature_count: usize,
    pub export_names: Vec<String>,
    pub ca_cert_fingerprint_sha256: String,
}

/// Compiles multi-language source files (`.wasm`, `.wat`, `.rs`, `.c`, `.cpp`, `.go`, `.py`, `.ts`)
/// into a standard `.wasm` binary buffer and returns `(wasm_bytes, source_language)`.
pub fn load_or_compile_to_wasm(input_path: &Path) -> AegisResult<(Vec<u8>, String)> {
    let ext = input_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    match ext.as_str() {
        "wasm" => {
            let bytes = std::fs::read(input_path)?;
            Ok((bytes, "wasm".to_string()))
        }
        "wat" => {
            let bytes = wat::parse_file(input_path)
                .map_err(|e| AegisError::Wasm(format!("Failed to assemble WAT: {}", e)))?;
            Ok((bytes, "wat".to_string()))
        }
        "rs" => {
            let out_wasm = temp_wasm_path("rust");
            let status = Command::new("rustc")
                .args([
                    "--crate-type=cdylib",
                    "--target=wasm32-unknown-unknown",
                    "-C",
                    "opt-level=2",
                    "-C",
                    "strip=symbols",
                ])
                .arg(input_path)
                .arg("-o")
                .arg(&out_wasm)
                .status()
                .map_err(|e| AegisError::Wasm(format!("Failed to invoke rustc: {}", e)))?;
            if !status.success() {
                return Err(AegisError::Wasm(format!(
                    "rustc wasm32 compilation failed for {}",
                    input_path.display()
                )));
            }
            let bytes = std::fs::read(&out_wasm)?;
            let _ = std::fs::remove_file(&out_wasm);
            Ok((bytes, "rust".to_string()))
        }
        "c" | "cpp" | "cc" => {
            let out_wasm = temp_wasm_path("c");
            let is_cpp = ext != "c";
            let (compiler_bin, augmented_path) = resolve_wasm_clang(is_cpp);
            let mut cmd = Command::new(&compiler_bin);
            cmd.env("PATH", augmented_path)
                .args(["--target=wasm32", "-O2", "-nostdlib"]);
            if is_cpp {
                cmd.args(["-fno-exceptions", "-fno-rtti"]);
            }
            let status = cmd
                .args(["-Wl,--no-entry", "-Wl,--export-all", "-Wl,--strip-all"])
                .arg(input_path)
                .arg("-o")
                .arg(&out_wasm)
                .status()
                .map_err(|e| {
                    AegisError::Wasm(format!("Failed to invoke {}: {}", compiler_bin, e))
                })?;
            if !status.success() {
                return Err(AegisError::Wasm(format!(
                    "{} --target=wasm32 compilation failed (ensure LLVM clang + wasm-ld are installed)",
                    compiler_bin
                )));
            }
            let bytes = std::fs::read(&out_wasm)?;
            let _ = std::fs::remove_file(&out_wasm);
            Ok((bytes, if is_cpp { "cpp" } else { "c" }.to_string()))
        }
        "go" => {
            let out_wasm = temp_wasm_path("go");
            let tinygo_ok = Command::new("tinygo")
                .args(["build", "-o"])
                .arg(&out_wasm)
                .args(["-target=wasm-unknown", "-scheduler=none", "-no-debug"])
                .arg(input_path)
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);

            if !tinygo_ok {
                let go_compiler_pkg = locate_go_wasm_compiler(input_path).ok_or_else(|| {
                    AegisError::Wasm(
                        "Neither TinyGo nor examples/go_pricing/cmd/compile_wasm found".into(),
                    )
                })?;
                let abs_input =
                    std::fs::canonicalize(input_path).unwrap_or_else(|_| input_path.to_path_buf());
                let go_mod_root = go_compiler_pkg
                    .parent()
                    .and_then(|p| p.parent())
                    .unwrap_or_else(|| Path::new("."));
                let status = Command::new("go")
                    .current_dir(go_mod_root)
                    .args(["run", "./cmd/compile_wasm"])
                    .arg(&abs_input)
                    .arg(&out_wasm)
                    .status()
                    .map_err(|e| AegisError::Wasm(format!("Failed to invoke go: {}", e)))?;
                if !status.success() {
                    return Err(AegisError::Wasm(format!(
                        "Go-to-Wasm compilation failed for {}",
                        input_path.display()
                    )));
                }
            }
            let bytes = std::fs::read(&out_wasm)?;
            let _ = std::fs::remove_file(&out_wasm);
            Ok((bytes, "go".to_string()))
        }
        "py" => {
            let out_wasm = temp_wasm_path("py");
            let compiler_script =
                locate_helper_script(input_path, "examples/py_policy/compile_wasm.py").ok_or_else(
                    || {
                        AegisError::Wasm(
                            "Cannot locate examples/py_policy/compile_wasm.py to compile Python target to Wasm".into(),
                        )
                    },
                )?;
            let python_bin = select_python_binary();
            let status = Command::new(&python_bin)
                .arg(&compiler_script)
                .arg(input_path)
                .arg(&out_wasm)
                .status()
                .map_err(|e| {
                    AegisError::Wasm(format!("Failed to invoke Python Wasm compiler: {}", e))
                })?;
            if !status.success() {
                return Err(AegisError::Wasm(format!(
                    "Python-to-Wasm compilation failed for {}",
                    input_path.display()
                )));
            }
            let bytes = std::fs::read(&out_wasm)?;
            let _ = std::fs::remove_file(&out_wasm);
            Ok((bytes, "python".to_string()))
        }
        "ts" => {
            let out_wasm = temp_wasm_path("ts");
            let asc_ok = Command::new("asc")
                .arg(input_path)
                .args(["--outFile"])
                .arg(&out_wasm)
                .args(["-O3", "--noAssert"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);

            if !asc_ok {
                let compiler_script =
                    locate_helper_script(input_path, "examples/ts_risk/compile_wasm.mjs")
                        .ok_or_else(|| {
                            AegisError::Wasm(
                                "Neither AssemblyScript (`asc`) nor examples/ts_risk/compile_wasm.mjs found".into(),
                            )
                        })?;
                let status = Command::new("node")
                    .arg(&compiler_script)
                    .arg(input_path)
                    .arg(&out_wasm)
                    .status()
                    .map_err(|e| {
                        AegisError::Wasm(format!("Failed to invoke node TS compiler: {}", e))
                    })?;
                if !status.success() {
                    return Err(AegisError::Wasm(format!(
                        "TypeScript-to-Wasm compilation failed for {}",
                        input_path.display()
                    )));
                }
            }
            let bytes = std::fs::read(&out_wasm)?;
            let _ = std::fs::remove_file(&out_wasm);
            Ok((bytes, "typescript".to_string()))
        }
        other => Err(AegisError::Wasm(format!(
            "Unsupported input extension '.{}' (supported: .wasm, .wat, .rs, .c, .cpp, .go, .py, .ts)",
            other
        ))),
    }
}

fn temp_wasm_path(prefix: &str) -> PathBuf {
    std::env::temp_dir().join(format!("aegis_{}_{}.wasm", prefix, Uuid::new_v4().simple()))
}

fn resolve_wasm_clang(is_cpp: bool) -> (String, String) {
    let bin_name = if is_cpp { "clang++" } else { "clang" };
    let candidates = [
        format!("/opt/homebrew/opt/llvm/bin/{}", bin_name),
        format!("/usr/local/opt/llvm/bin/{}", bin_name),
    ];
    let compiler = candidates
        .iter()
        .find(|p| Path::new(p).exists())
        .cloned()
        .unwrap_or_else(|| bin_name.to_string());

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let augmented = format!(
        "/opt/homebrew/opt/llvm/bin:/opt/homebrew/opt/lld/bin:/usr/local/opt/llvm/bin:/usr/local/opt/lld/bin:{}",
        orig_path
    );
    (compiler, augmented)
}

fn locate_go_wasm_compiler(input_path: &Path) -> Option<PathBuf> {
    let direct = PathBuf::from("examples/go_pricing/cmd/compile_wasm");
    if direct.join("main.go").exists() {
        return Some(direct);
    }
    if let Some(parent) = input_path.parent() {
        let nested = parent.join("cmd/compile_wasm");
        if nested.join("main.go").exists() {
            return Some(nested);
        }
    }
    None
}

fn locate_helper_script(input_path: &Path, relative_from_repo: &str) -> Option<PathBuf> {
    let direct = PathBuf::from(relative_from_repo);
    if direct.exists() {
        return Some(direct);
    }
    if let Some(parent) = input_path.parent() {
        let sibling = parent.join(
            Path::new(relative_from_repo)
                .file_name()
                .unwrap_or_default(),
        );
        if sibling.exists() {
            return Some(sibling);
        }
    }
    None
}

pub fn select_python_binary() -> String {
    let venv_py = Path::new(".venv/bin/python");
    if venv_py.exists() {
        return venv_py.to_string_lossy().to_string();
    }
    "python3".to_string()
}

fn random_opaque_id(prefix: &str) -> String {
    let mut b = [0u8; 8];
    OsRng.fill_bytes(&mut b);
    format!("{}_{}", prefix, hex::encode(b))
}

#[derive(Debug, Clone)]
struct ParsedFuncType {
    params: Vec<WasmValType>,
    results: Vec<WasmValType>,
}

/// Backward-compatible helper using default shatter options (all client-leased).
pub async fn shatter_and_encrypt_wasm(
    wasm_bytes: &[u8],
    source_language: &str,
    ca_cert_pem: &str,
    ca_provider_backend: &str,
    remote_provider: Option<&dyn CaProvider>,
) -> AegisResult<(AegisBundle, ProtectReport)> {
    let (bundle, _vault, report) = shatter_and_encrypt_wasm_with_options(
        wasm_bytes,
        source_language,
        ca_cert_pem,
        ca_provider_backend,
        remote_provider,
        &ShatterOptions::default(),
    )
    .await?;
    Ok((bundle, report))
}

/// Shatters a `.wasm` binary into 3 independently encrypted layers + encrypted manifest,
/// shattering `call_indirect` function tables into Layer 2, preserving external WASI imports,
/// and optionally stripping designated or auto-selected Crown-Jewel functions into a separate
/// CA-only `CrownJewelVault` (0 bytes of Crown-Jewel code in the client `.aegis` bundle!).
pub async fn shatter_and_encrypt_wasm_with_options(
    wasm_bytes: &[u8],
    source_language: &str,
    ca_cert_pem: &str,
    ca_provider_backend: &str,
    remote_provider: Option<&dyn CaProvider>,
    opts: &ShatterOptions,
) -> AegisResult<(AegisBundle, Option<CrownJewelVault>, ProtectReport)> {
    let (_, _, ca_cert_fp) = parse_x509_cert_pem(ca_cert_pem)?;
    let ca_key_id = match remote_provider {
        Some(p) => p.key_id(),
        None => format!("cert-sha256:{}", &ca_cert_fp[..16]),
    };

    let original_wasm_sha256 = sha256_hex(wasm_bytes);
    let bundle_id = Uuid::new_v4().to_string();

    // ---- Phase 1: Parse full Wasm module (types, imports, tables/elements, memory, globals, exports, code) ----
    let mut types: Vec<ParsedFuncType> = Vec::new();
    let mut external_imports: Vec<ExternalImportSpec> = Vec::new();
    let mut defined_func_type_indices: Vec<u32> = Vec::new();
    let mut exports_by_func_idx: HashMap<u32, Vec<String>> = HashMap::new();
    let mut memory_spec: Option<MemorySpec> = None;
    let mut globals: Vec<GlobalSpec> = Vec::new();
    let mut data_segments: Vec<DataSegmentSpec> = Vec::new();
    let mut table_elements: Vec<(u32, u32, u32)> = Vec::new(); // (table_index, elem_slot, orig_func_idx)
    let mut raw_bodies: Vec<(Vec<(u32, WasmValType)>, Vec<Operator<'_>>)> = Vec::new();

    for payload in Parser::new(0).parse_all(wasm_bytes) {
        let payload =
            payload.map_err(|e| AegisError::Wasm(format!("Wasm parse error: {}", e)))?;
        match payload {
            Payload::TypeSection(reader) => {
                for rec_group in reader {
                    let rec_group = rec_group
                        .map_err(|e| AegisError::Wasm(format!("Type section error: {}", e)))?;
                    for sub_type in rec_group.into_types() {
                        if let CompositeInnerType::Func(ft) = sub_type.composite_type.inner {
                            let params = ft
                                .params()
                                .iter()
                                .map(|&vt| WasmValType::from_parser(vt))
                                .collect::<AegisResult<Vec<_>>>()?;
                            let results = ft
                                .results()
                                .iter()
                                .map(|&vt| WasmValType::from_parser(vt))
                                .collect::<AegisResult<Vec<_>>>()?;
                            types.push(ParsedFuncType { params, results });
                        }
                    }
                }
            }
            Payload::ImportSection(reader) => {
                for imp in reader {
                    let imp =
                        imp.map_err(|e| AegisError::Wasm(format!("Import section error: {}", e)))?;
                    if let wasmparser::TypeRef::Func(ty_idx) = imp.ty {
                        let ft = types.get(ty_idx as usize).ok_or_else(|| {
                            AegisError::Wasm(format!("Import '{}' invalid type {}", imp.name, ty_idx))
                        })?;
                        external_imports.push(ExternalImportSpec {
                            module: imp.module.to_string(),
                            name: imp.name.to_string(),
                            params: ft.params.clone(),
                            results: ft.results.clone(),
                        });
                    }
                }
            }
            Payload::FunctionSection(reader) => {
                for ty_idx in reader {
                    let ty_idx = ty_idx.map_err(|e| {
                        AegisError::Wasm(format!("Function section error: {}", e))
                    })?;
                    defined_func_type_indices.push(ty_idx);
                }
            }
            Payload::MemorySection(reader) => {
                for mem in reader {
                    let mem =
                        mem.map_err(|e| AegisError::Wasm(format!("Memory section error: {}", e)))?;
                    if memory_spec.is_none() {
                        memory_spec = Some(MemorySpec {
                            min_pages: mem.initial,
                            max_pages: mem.maximum,
                            data_segments: Vec::new(),
                        });
                    }
                }
            }
            Payload::GlobalSection(reader) => {
                for (idx, g) in reader.into_iter().enumerate() {
                    let g =
                        g.map_err(|e| AegisError::Wasm(format!("Global section error: {}", e)))?;
                    let val_type = WasmValType::from_parser(g.ty.content_type)?;
                    let mut init_i32 = None;
                    let mut init_i64 = None;
                    let mut init_f32 = None;
                    let mut init_f64 = None;
                    let mut ops = g.init_expr.get_operators_reader();
                    while !ops.eof() {
                        match ops.read() {
                            Ok(Operator::I32Const { value }) => init_i32 = Some(value),
                            Ok(Operator::I64Const { value }) => init_i64 = Some(value),
                            Ok(Operator::F32Const { value }) => {
                                init_f32 = Some(f32::from_bits(value.bits()))
                            }
                            Ok(Operator::F64Const { value }) => {
                                init_f64 = Some(f64::from_bits(value.bits()))
                            }
                            _ => {}
                        }
                    }
                    globals.push(GlobalSpec {
                        index: idx as u32,
                        val_type,
                        mutable: g.ty.mutable,
                        init_i32,
                        init_i64,
                        init_f32,
                        init_f64,
                    });
                }
            }
            Payload::ExportSection(reader) => {
                for exp in reader {
                    let exp =
                        exp.map_err(|e| AegisError::Wasm(format!("Export section error: {}", e)))?;
                    if exp.kind == ExternalKind::Func {
                        exports_by_func_idx
                            .entry(exp.index)
                            .or_default()
                            .push(exp.name.to_string());
                    }
                }
            }
            Payload::ElementSection(reader) => {
                for elem in reader {
                    let elem =
                        elem.map_err(|e| AegisError::Wasm(format!("Element section error: {}", e)))?;
                    if let ElementKind::Active {
                        table_index,
                        offset_expr,
                    } = elem.kind
                    {
                        let tbl_idx = table_index.unwrap_or(0);
                        let mut base_offset = 0u32;
                        let mut ops = offset_expr.get_operators_reader();
                        while !ops.eof() {
                            if let Ok(Operator::I32Const { value }) = ops.read() {
                                base_offset = value as u32;
                            }
                        }
                        match elem.items {
                            ElementItems::Functions(func_reader) => {
                                for (k, func_idx) in func_reader.into_iter().enumerate() {
                                    let fidx = func_idx.map_err(|e| {
                                        AegisError::Wasm(format!("Element func parse error: {}", e))
                                    })?;
                                    table_elements.push((tbl_idx, base_offset + (k as u32), fidx));
                                }
                            }
                            ElementItems::Expressions(_, expr_reader) => {
                                for (k, expr) in expr_reader.into_iter().enumerate() {
                                    let expr = expr.map_err(|e| {
                                        AegisError::Wasm(format!("Element expr parse error: {}", e))
                                    })?;
                                    let mut er = expr.get_operators_reader();
                                    while !er.eof() {
                                        if let Ok(Operator::RefFunc { function_index }) = er.read() {
                                            table_elements.push((
                                                tbl_idx,
                                                base_offset + (k as u32),
                                                function_index,
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Payload::DataSection(reader) => {
                for data in reader {
                    let data =
                        data.map_err(|e| AegisError::Wasm(format!("Data section error: {}", e)))?;
                    if let wasmparser::DataKind::Active { offset_expr, .. } = data.kind {
                        let mut offset = 0u32;
                        let mut ops = offset_expr.get_operators_reader();
                        while !ops.eof() {
                            if let Ok(Operator::I32Const { value }) = ops.read() {
                                offset = value as u32;
                            }
                        }
                        data_segments.push(DataSegmentSpec {
                            offset,
                            bytes_b64: B64.encode(data.data),
                        });
                    }
                }
            }
            Payload::CodeSectionEntry(body) => {
                let mut locals = Vec::new();
                let locals_reader = body
                    .get_locals_reader()
                    .map_err(|e| AegisError::Wasm(format!("Locals reader error: {}", e)))?;
                for loc in locals_reader {
                    let (count, vt) = loc
                        .map_err(|e| AegisError::Wasm(format!("Local parse error: {}", e)))?;
                    locals.push((count, WasmValType::from_parser(vt)?));
                }
                let mut ops = Vec::new();
                let mut ops_reader = body
                    .get_operators_reader()
                    .map_err(|e| AegisError::Wasm(format!("Operators reader error: {}", e)))?;
                while !ops_reader.eof() {
                    let op = ops_reader
                        .read()
                        .map_err(|e| AegisError::Wasm(format!("Operator decode error: {}", e)))?;
                    ops.push(op);
                }
                raw_bodies.push((locals, ops));
            }
            _ => {}
        }
    }

    if defined_func_type_indices.is_empty() || raw_bodies.is_empty() {
        return Err(AegisError::Wasm(
            "Input Wasm module contains zero defined functions".into(),
        ));
    }
    if defined_func_type_indices.len() != raw_bodies.len() {
        return Err(AegisError::Wasm(
            "Mismatch between Wasm Function section and Code section lengths".into(),
        ));
    }

    if let Some(ref mut mem) = memory_spec {
        mem.data_segments = data_segments;
    }

    let num_imported_funcs = external_imports.len() as u32;
    let num_defined = defined_func_type_indices.len();

    // ---- Phase 2: Assign randomized opaque IDs + decide Crown-Jewel Enclave-Only functions ----
    let mut func_idx_to_opaque: HashMap<u32, String> = HashMap::with_capacity(num_defined);
    let mut func_idx_to_sig_id: HashMap<u32, String> = HashMap::with_capacity(num_defined);
    let mut func_idx_to_type: HashMap<u32, ParsedFuncType> = HashMap::with_capacity(num_defined);

    for d in 0..num_defined {
        let orig_func_idx = num_imported_funcs + (d as u32);
        let ty_idx = defined_func_type_indices[d] as usize;
        let ftype = types.get(ty_idx).ok_or_else(|| {
            AegisError::Wasm(format!("Invalid type index {} for func {}", ty_idx, d))
        })?;
        func_idx_to_opaque.insert(orig_func_idx, random_opaque_id("fn"));
        func_idx_to_sig_id.insert(orig_func_idx, random_opaque_id("sig"));
        func_idx_to_type.insert(orig_func_idx, ftype.clone());
    }

    let crown_jewel_func_indices = select_crown_jewel_functions(
        num_imported_funcs,
        &raw_bodies,
        &exports_by_func_idx,
        &table_elements,
        opts,
    );

    let locality_for = |orig_idx: u32| -> ExecutionLocality {
        if crown_jewel_func_indices.contains(&orig_idx) {
            ExecutionLocality::EnclaveOnly
        } else {
            ExecutionLocality::ClientLeased
        }
    };

    // ---- Phase 3: 2-pass function shattering + Layer 2 direct & indirect table edges ----
    let mut body_payloads: Vec<(u32, FunctionBodyPayload)> = Vec::with_capacity(num_defined);
    let mut sig_payloads: Vec<(u32, FunctionSignaturePayload)> = Vec::with_capacity(num_defined);
    let mut edge_payloads: Vec<CallEdgePayload> = Vec::new();
    let mut export_records: Vec<ExportRecord> = Vec::new();

    for (d, (locals, ops)) in raw_bodies.into_iter().enumerate() {
        let orig_func_idx = num_imported_funcs + (d as u32);
        let opaque_fn_id = func_idx_to_opaque[&orig_func_idx].clone();
        let sig_id = func_idx_to_sig_id[&orig_func_idx].clone();
        let ftype = &func_idx_to_type[&orig_func_idx];

        let primary_export = exports_by_func_idx
            .get(&orig_func_idx)
            .and_then(|v| v.first())
            .cloned();
        if let Some(exp_names) = exports_by_func_idx.get(&orig_func_idx) {
            for exp_name in exp_names {
                export_records.push(ExportRecord {
                    name: exp_name.clone(),
                    opaque_fn_id: opaque_fn_id.clone(),
                    sig_id: sig_id.clone(),
                });
            }
        }

        // Pass 1: Discover all direct internal call sites & call_indirect sites to fix slot indices.
        let mut edge_slots: Vec<String> = Vec::new();
        let mut call_op_to_edge: Vec<(usize, String, u32)> = Vec::new(); // (op_pos, edge_id, local_slot)
        let mut indirect_call_sites: Vec<IndirectCallSiteSpec> = Vec::new();
        let mut indirect_op_to_slot: HashMap<usize, u32> = HashMap::new();
        let mut call_site_counter = 0u32;

        for (op_pos, op) in ops.iter().enumerate() {
            match op {
                Operator::Call { function_index } if *function_index >= num_imported_funcs => {
                    let dst_opaque_id =
                        func_idx_to_opaque.get(function_index).ok_or_else(|| {
                            AegisError::Wasm(format!(
                                "Function {} calls unknown target {}",
                                orig_func_idx, function_index
                            ))
                        })?;
                    let dst_sig_id = &func_idx_to_sig_id[function_index];
                    let dst_type = &func_idx_to_type[function_index];

                    let edge_id = random_opaque_id("edge");
                    let local_edge_slot = edge_slots.len() as u32;
                    edge_slots.push(edge_id.clone());
                    call_op_to_edge.push((op_pos, edge_id.clone(), local_edge_slot));

                    edge_payloads.push(CallEdgePayload {
                        edge_id,
                        src_opaque_id: opaque_fn_id.clone(),
                        dst_opaque_id: dst_opaque_id.clone(),
                        call_site_index: call_site_counter,
                        edge_kind: "direct_call".to_string(),
                        dst_locality: locality_for(*function_index),
                        target_sig_id: dst_sig_id.clone(),
                        target_params: dst_type.params.clone(),
                        target_results: dst_type.results.clone(),
                    });
                    call_site_counter += 1;
                }
                Operator::CallIndirect {
                    type_index,
                    table_index,
                } => {
                    let expected_ft = types.get(*type_index as usize).ok_or_else(|| {
                        AegisError::Wasm(format!("call_indirect invalid type {}", type_index))
                    })?;
                    let ind_idx = indirect_call_sites.len() as u32;
                    indirect_call_sites.push(IndirectCallSiteSpec {
                        slot_idx: ind_idx,
                        table_index: *table_index,
                        expected_params: expected_ft.params.clone(),
                        expected_results: expected_ft.results.clone(),
                    });
                    indirect_op_to_slot.insert(op_pos, ind_idx);
                }
                _ => {}
            }
        }

        let call_map: HashMap<usize, (String, u32)> = call_op_to_edge
            .into_iter()
            .map(|(pos, eid, slot)| (pos, (eid, slot)))
            .collect();

        // Pass 2: Emit rewritten standalone Wasm body with exact import slot layout:
        //   [0 .. num_imported_funcs)                       -> external host/WASI imports
        //   [num_imported_funcs .. +edge_slots.len())       -> direct Layer-2 edge trampolines
        //   [+edge_slots.len() .. +indirect_call_sites.len())-> shattered call_indirect trampolines
        let enc_locals: Vec<(u32, wasm_encoder::ValType)> = locals
            .iter()
            .map(|(cnt, vt)| (*cnt, vt.to_encoder()))
            .collect();
        let mut enc_fn = EncFunction::new(enc_locals);
        let mut instruction_ir: Vec<String> = Vec::with_capacity(ops.len());
        let mut uses_memory = false;
        let mut used_globals: Vec<u32> = Vec::new();
        let mut cur_stack: i32 = 0;
        let mut max_stack: i32 = 0;

        for (op_pos, op) in ops.iter().enumerate() {
            match op {
                Operator::Call { function_index } => {
                    if *function_index < num_imported_funcs {
                        let imp = &external_imports[*function_index as usize];
                        enc_fn.instruction(&EncInstr::Call(*function_index));
                        instruction_ir.push(format!("call_import {}::{}", imp.module, imp.name));
                        cur_stack = (cur_stack - imp.params.len() as i32).max(0)
                            + imp.results.len() as i32;
                        max_stack = max_stack.max(cur_stack);
                    } else {
                        let (eid, edge_slot) = &call_map[&op_pos];
                        let target_import_idx = num_imported_funcs + edge_slot;
                        enc_fn.instruction(&EncInstr::Call(target_import_idx));
                        instruction_ir.push(format!("call @{}", eid));
                        let dst_type = &func_idx_to_type[function_index];
                        cur_stack = (cur_stack - dst_type.params.len() as i32).max(0)
                            + dst_type.results.len() as i32;
                        max_stack = max_stack.max(cur_stack);
                    }
                }
                Operator::CallIndirect { table_index, .. } => {
                    let ind_idx = indirect_op_to_slot[&op_pos];
                    let target_import_idx =
                        num_imported_funcs + (edge_slots.len() as u32) + ind_idx;
                    let spec = &indirect_call_sites[ind_idx as usize];
                    enc_fn.instruction(&EncInstr::Call(target_import_idx));
                    instruction_ir.push(format!("call_indirect @table_{}_site_{}", table_index, ind_idx));
                    cur_stack = (cur_stack - (spec.expected_params.len() as i32 + 1)).max(0)
                        + spec.expected_results.len() as i32;
                    max_stack = max_stack.max(cur_stack);
                }
                other => {
                    let (enc_instr, ir_str, stack_delta, mem_flag, glob_idx) =
                        translate_non_call_operator(other)?;
                    if mem_flag {
                        uses_memory = true;
                    }
                    if let Some(g) = glob_idx {
                        if !used_globals.contains(&g) {
                            used_globals.push(g);
                        }
                    }
                    enc_fn.instruction(&enc_instr);
                    instruction_ir.push(ir_str);
                    cur_stack = (cur_stack + stack_delta).max(0);
                    max_stack = max_stack.max(cur_stack);
                }
            }
        }

        let mut encoded_body_bytes = Vec::new();
        enc_fn.encode(&mut encoded_body_bytes);

        let instruction_count = instruction_ir.len();
        body_payloads.push((
            orig_func_idx,
            FunctionBodyPayload {
                opaque_fn_id: opaque_fn_id.clone(),
                sig_id: sig_id.clone(),
                rewritten_body_wasm_b64: B64.encode(&encoded_body_bytes),
                edge_slots,
                external_import_count: num_imported_funcs,
                indirect_call_sites,
                instruction_ir,
                uses_memory,
                used_globals,
                instruction_count,
            },
        ));

        sig_payloads.push((
            orig_func_idx,
            FunctionSignaturePayload {
                sig_id,
                opaque_fn_id,
                params: ftype.params.clone(),
                results: ftype.results.clone(),
                locals,
                max_stack_depth: max_stack.max(1) as u32,
                export_name: primary_export,
            },
        ));
    }

    // ---- Phase 3b: Shatter `call_indirect` Element Table slots into Layer 2 Encrypted Edges ----
    let mut indirect_table_edges = 0usize;
    for (table_index, elem_slot, orig_target_idx) in &table_elements {
        if let (Some(dst_opaque_id), Some(dst_sig_id), Some(dst_type)) = (
            func_idx_to_opaque.get(orig_target_idx),
            func_idx_to_sig_id.get(orig_target_idx),
            func_idx_to_type.get(orig_target_idx),
        ) {
            let token = sha256_hex(
                format!("aegis:tbl:{}:{}:{}", bundle_id, table_index, elem_slot).as_bytes(),
            );
            let tbl_edge_id = format!("tbl_{}", &token[..16]);
            edge_payloads.push(CallEdgePayload {
                edge_id: tbl_edge_id,
                src_opaque_id: format!("__table_{}", table_index),
                dst_opaque_id: dst_opaque_id.clone(),
                call_site_index: *elem_slot,
                edge_kind: "indirect_table_slot".to_string(),
                dst_locality: locality_for(*orig_target_idx),
                target_sig_id: dst_sig_id.clone(),
                target_params: dst_type.params.clone(),
                target_results: dst_type.results.clone(),
            });
            indirect_table_edges += 1;
        }
    }

    // Collect opaque IDs of Crown Jewels.
    let crown_jewel_ids: Vec<String> = crown_jewel_func_indices
        .iter()
        .filter_map(|idx| func_idx_to_opaque.get(idx).cloned())
        .collect();
    let crown_jewel_opaque_set: HashSet<&str> =
        crown_jewel_ids.iter().map(|s| s.as_str()).collect();

    // Compute deterministic structural verification digest (stored inside encrypted manifest).
    let mut sig_histogram: BTreeMap<String, usize> = BTreeMap::new();
    for (_, s) in &sig_payloads {
        let key = format!("{:?}->{:?}", s.params, s.results);
        *sig_histogram.entry(key).or_insert(0) += 1;
    }
    let mut sorted_exports: Vec<String> = export_records.iter().map(|e| e.name.clone()).collect();
    sorted_exports.sort();
    let structural_digest_sha256 = sha256_hex(
        format!(
            "fns={}|edges={}|exports={:?}|sigs={:?}",
            body_payloads.len(),
            edge_payloads.len(),
            sorted_exports,
            sig_histogram
        )
        .as_bytes(),
    );

    let manifest_payload = ModuleManifestPayload {
        exports: export_records,
        memory: memory_spec,
        globals,
        external_imports: external_imports.clone(),
        has_indirect_table: indirect_table_edges > 0,
        crown_jewel_ids: crown_jewel_ids.clone(),
        function_count: body_payloads.len(),
        edge_count: edge_payloads.len(),
        structural_digest_sha256,
    };

    // ---- Phase 4: Encrypt all 3 layers + manifest, splitting Crown Jewels to CA-only Vault ----
    let manifest_id = random_opaque_id("manifest");
    let manifest_aad = format!("aegis:v1:{}:manifest:{}", bundle_id, manifest_id).into_bytes();
    let manifest_dek = generate_ephemeral_dek();
    let manifest_pt = Zeroizing::new(serde_json::to_vec(&manifest_payload)?);
    let manifest_ct = aes_gcm_encrypt(&manifest_dek, &manifest_pt, &manifest_aad)?;
    let manifest_wrapped = wrap_dek_dispatch(
        &manifest_dek,
        &manifest_aad,
        ca_cert_pem,
        &ca_key_id,
        remote_provider,
    )
    .await?;
    drop(manifest_pt);
    drop(manifest_dek);

    let encrypted_manifest = EncryptedManifestEntry {
        manifest_id,
        ciphertext: manifest_ct,
        wrapped_dek: manifest_wrapped,
    };

    // Layer 1: Encrypted Function Bodies (Crown Jewels stripped from client bundle -> CA Enclave Vault!)
    let mut client_encrypted_functions = Vec::with_capacity(body_payloads.len());
    let mut vault_functions = Vec::new();
    let mut vault_edge_ids_needed: HashSet<String> = HashSet::new();
    let mut vault_sig_ids_needed: HashSet<String> = HashSet::new();

    for (orig_idx, body) in &body_payloads {
        let is_cj = crown_jewel_func_indices.contains(orig_idx);
        let aad = format!("aegis:v1:{}:fn:{}", bundle_id, body.opaque_fn_id).into_bytes();
        let dek = generate_ephemeral_dek();
        let pt = Zeroizing::new(serde_json::to_vec(body)?);
        let ct = aes_gcm_encrypt(&dek, &pt, &aad)?;
        let wrapped =
            wrap_dek_dispatch(&dek, &aad, ca_cert_pem, &ca_key_id, remote_provider).await?;
        drop(pt);
        drop(dek);

        if is_cj {
            for eid in &body.edge_slots {
                vault_edge_ids_needed.insert(eid.clone());
            }
            vault_sig_ids_needed.insert(body.sig_id.clone());

            vault_functions.push(EncryptedFunctionEntry {
                opaque_fn_id: body.opaque_fn_id.clone(),
                sig_id: body.sig_id.clone(),
                execution_locality: ExecutionLocality::EnclaveOnly,
                ciphertext: Some(ct),
                wrapped_dek: Some(wrapped),
            });

            // Client receives ONLY an empty zero-byte EnclaveOnly stub!
            client_encrypted_functions.push(EncryptedFunctionEntry {
                opaque_fn_id: body.opaque_fn_id.clone(),
                sig_id: body.sig_id.clone(),
                execution_locality: ExecutionLocality::EnclaveOnly,
                ciphertext: None,
                wrapped_dek: None,
            });
        } else {
            client_encrypted_functions.push(EncryptedFunctionEntry {
                opaque_fn_id: body.opaque_fn_id.clone(),
                sig_id: body.sig_id.clone(),
                execution_locality: ExecutionLocality::ClientLeased,
                ciphertext: Some(ct),
                wrapped_dek: Some(wrapped),
            });
        }
    }

    // Layer 2: Encrypted Call-Graph Dispatch Edges (direct + shattered call_indirect table edges)
    let mut encrypted_edges = Vec::with_capacity(edge_payloads.len());
    let mut vault_edges = Vec::new();
    for edge in &edge_payloads {
        let aad = format!("aegis:v1:{}:edge:{}", bundle_id, edge.edge_id).into_bytes();
        let dek = generate_ephemeral_dek();
        let pt = Zeroizing::new(serde_json::to_vec(edge)?);
        let ct = aes_gcm_encrypt(&dek, &pt, &aad)?;
        let wrapped =
            wrap_dek_dispatch(&dek, &aad, ca_cert_pem, &ca_key_id, remote_provider).await?;
        drop(pt);
        drop(dek);

        let entry = EncryptedEdgeEntry {
            edge_id: edge.edge_id.clone(),
            ciphertext: ct,
            wrapped_dek: wrapped,
        };
        if vault_edge_ids_needed.contains(&edge.edge_id) {
            vault_edges.push(entry.clone());
        }
        encrypted_edges.push(entry);
    }

    // Layer 3: Encrypted Function Type / Stack Signatures
    let mut encrypted_signatures = Vec::with_capacity(sig_payloads.len());
    let mut vault_signatures = Vec::new();
    for (_, sig) in &sig_payloads {
        let aad = format!("aegis:v1:{}:sig:{}", bundle_id, sig.sig_id).into_bytes();
        let dek = generate_ephemeral_dek();
        let pt = Zeroizing::new(serde_json::to_vec(sig)?);
        let ct = aes_gcm_encrypt(&dek, &pt, &aad)?;
        let wrapped =
            wrap_dek_dispatch(&dek, &aad, ca_cert_pem, &ca_key_id, remote_provider).await?;
        drop(pt);
        drop(dek);

        let entry = EncryptedSignatureEntry {
            sig_id: sig.sig_id.clone(),
            ciphertext: ct,
            wrapped_dek: wrapped,
        };
        if vault_sig_ids_needed.contains(&sig.sig_id)
            || crown_jewel_opaque_set.contains(sig.opaque_fn_id.as_str())
        {
            vault_signatures.push(entry.clone());
        }
        encrypted_signatures.push(entry);
    }

    // Shuffle all three layers independently with CSPRNG to destroy structural order locality.
    client_encrypted_functions.shuffle(&mut OsRng);
    encrypted_edges.shuffle(&mut OsRng);
    encrypted_signatures.shuffle(&mut OsRng);

    let client_leased_count = client_encrypted_functions
        .iter()
        .filter(|f| f.execution_locality == ExecutionLocality::ClientLeased)
        .count();
    let crown_jewel_count = vault_functions.len();

    let created_at = Utc::now().to_rfc3339();
    let enclave_vault = if !vault_functions.is_empty() {
        Some(CrownJewelVault {
            format_version: BUNDLE_FORMAT_VERSION.to_string(),
            bundle_id: bundle_id.clone(),
            original_wasm_sha256: original_wasm_sha256.clone(),
            created_at: created_at.clone(),
            ca_cert_fingerprint_sha256: ca_cert_fp.clone(),
            crown_jewel_functions: vault_functions,
            crown_jewel_signatures: vault_signatures,
            crown_jewel_edges: vault_edges,
        })
    } else {
        None
    };

    let bundle = AegisBundle {
        format_version: BUNDLE_FORMAT_VERSION.to_string(),
        bundle_id: bundle_id.clone(),
        created_at,
        source_language: source_language.to_string(),
        original_wasm_sha256: original_wasm_sha256.clone(),
        ca_key_id,
        ca_cert_fingerprint_sha256: ca_cert_fp.clone(),
        ca_provider_backend: ca_provider_backend.to_string(),
        zero_local_secrets: true,
        encrypted_manifest,
        encrypted_functions: client_encrypted_functions,
        encrypted_edges,
        encrypted_signatures,
    };

    let ciphertext_layers_sha256 = bundle.ciphertext_layers_sha256();
    let serialized = serde_json::to_vec_pretty(&bundle)?;
    let bundle_sha256 = sha256_hex(&serialized);

    let report = ProtectReport {
        bundle_id,
        source_language: source_language.to_string(),
        original_wasm_sha256,
        bundle_sha256,
        ciphertext_layers_sha256,
        function_count: bundle.encrypted_functions.len(),
        client_leased_functions: client_leased_count,
        crown_jewel_functions: crown_jewel_count,
        crown_jewel_ids,
        edge_count: bundle.encrypted_edges.len(),
        indirect_table_edges,
        external_import_count: external_imports.len(),
        signature_count: bundle.encrypted_signatures.len(),
        export_names: sorted_exports,
        ca_cert_fingerprint_sha256: ca_cert_fp,
    };

    Ok((bundle, enclave_vault, report))
}

/// Selects functions to promote to `ExecutionLocality::EnclaveOnly` (Crown Jewels):
/// 1. Any function explicitly listed in `opts.crown_jewel_names` (matched against export name or `#index`),
/// 2. Plus top `opts.auto_crown_jewels` highest IP-density pure functions (bitwise/arithmetic/branch-rich
///    functions without linear-memory/global/external-import dependencies so they run self-contained inside
///    the CA enclave, plus any transitive internal callees).
fn select_crown_jewel_functions(
    num_imported_funcs: u32,
    raw_bodies: &[(Vec<(u32, WasmValType)>, Vec<Operator<'_>>)],
    exports_by_func_idx: &HashMap<u32, Vec<String>>,
    table_elements: &[(u32, u32, u32)],
    opts: &ShatterOptions,
) -> HashSet<u32> {
    let mut selected: HashSet<u32> = HashSet::new();
    let mut call_graph: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut in_degree: HashMap<u32, usize> = HashMap::new();

    for (_, _, target_idx) in table_elements {
        if *target_idx >= num_imported_funcs {
            *in_degree.entry(*target_idx).or_insert(0) += 1;
        }
    }

    for (d, (_, ops)) in raw_bodies.iter().enumerate() {
        let fidx = num_imported_funcs + (d as u32);
        let mut callees = Vec::new();
        for op in ops {
            if let Operator::Call { function_index } = op {
                if *function_index >= num_imported_funcs {
                    callees.push(*function_index);
                    *in_degree.entry(*function_index).or_insert(0) += 1;
                }
            }
        }
        call_graph.insert(fidx, callees);
    }

    // 1. Explicit names
    if !opts.crown_jewel_names.is_empty() {
        let wanted: HashSet<String> = opts
            .crown_jewel_names
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        for (fidx, exp_names) in exports_by_func_idx {
            if exp_names.iter().any(|n| wanted.contains(n)) {
                selected.insert(*fidx);
            }
        }
        for w in &wanted {
            if let Some(num_str) = w.strip_prefix('#') {
                if let Ok(d) = num_str.parse::<u32>() {
                    if (d as usize) < raw_bodies.len() {
                        selected.insert(num_imported_funcs + d);
                    }
                }
            }
        }
    }

    // 2. Auto Crown-Jewel selection based on IP density (bitwise + arithmetic + centrality)
    if opts.auto_crown_jewels > 0 {
        let mut scored: Vec<(usize, u32)> = Vec::new();
        for (d, (_, ops)) in raw_bodies.iter().enumerate() {
            let fidx = num_imported_funcs + (d as u32);
            if selected.contains(&fidx) {
                continue;
            }
            // Only auto-select pure self-contained functions (no memory/globals/external calls/call_indirect)
            // that are NOT the sole top-level export (prefer core internal algorithms or secondary kernels).
            let mut pure = true;
            let mut score = 0usize;
            for op in ops {
                match op {
                    Operator::I32Load { .. }
                    | Operator::I64Load { .. }
                    | Operator::I32Store { .. }
                    | Operator::I64Store { .. }
                    | Operator::I32Load8S { .. }
                    | Operator::I32Load8U { .. }
                    | Operator::I32Store8 { .. }
                    | Operator::GlobalGet { .. }
                    | Operator::GlobalSet { .. }
                    | Operator::CallIndirect { .. } => {
                        pure = false;
                    }
                    Operator::Call { function_index } if *function_index < num_imported_funcs => {
                        pure = false;
                    }
                    Operator::I32Xor
                    | Operator::I32And
                    | Operator::I32Or
                    | Operator::I32Shl
                    | Operator::I32ShrS
                    | Operator::I32ShrU
                    | Operator::I32Rotl
                    | Operator::I32Rotr
                    | Operator::I64Xor => score += 4,
                    Operator::I32Mul
                    | Operator::I32DivS
                    | Operator::I32DivU
                    | Operator::I32RemS
                    | Operator::I32RemU => score += 3,
                    Operator::I32Add | Operator::I32Sub | Operator::If { .. } | Operator::Select => {
                        score += 1
                    }
                    _ => {}
                }
            }
            let has_internal_callees = !call_graph.get(&fidx).map(|v| v.is_empty()).unwrap_or(true);
            let is_exported = exports_by_func_idx.contains_key(&fidx);
            let indeg = *in_degree.get(&fidx).unwrap_or(&0);
            if pure && !has_internal_callees && (!is_exported || indeg > 0) {
                score += indeg * 3 + ops.len();
                scored.push((score, fidx));
            }
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        for (_, fidx) in scored.into_iter().take(opts.auto_crown_jewels) {
            selected.insert(fidx);
        }
    }

    // Transitively include any internal callees of selected Crown Jewels so enclave execution is self-contained.
    let mut stack: Vec<u32> = selected.iter().copied().collect();
    while let Some(cur) = stack.pop() {
        if let Some(callees) = call_graph.get(&cur) {
            for &c in callees {
                if selected.insert(c) {
                    stack.push(c);
                }
            }
        }
    }

    selected
}

async fn wrap_dek_dispatch(
    dek: &[u8; 32],
    aad: &[u8],
    ca_cert_pem: &str,
    ca_key_id: &str,
    remote_provider: Option<&dyn CaProvider>,
) -> AegisResult<WrappedDek> {
    if let Some(provider) = remote_provider {
        provider.wrap_dek(dek, aad).await
    } else {
        wrap_dek_with_cert_pem(ca_cert_pem, ca_key_id, dek, aad)
    }
}

fn translate_block_type(bt: wasmparser::BlockType) -> AegisResult<(EncBlockType, String)> {
    match bt {
        wasmparser::BlockType::Empty => Ok((EncBlockType::Empty, "".to_string())),
        wasmparser::BlockType::Type(vt) => {
            let wvt = WasmValType::from_parser(vt)?;
            let name = format!("(result {:?})", wvt).to_ascii_lowercase();
            Ok((EncBlockType::Result(wvt.to_encoder()), name))
        }
        wasmparser::BlockType::FuncType(idx) => {
            Ok((EncBlockType::FunctionType(idx), format!("(type {})", idx)))
        }
    }
}

fn enc_memarg(m: &wasmparser::MemArg) -> EncMemArg {
    EncMemArg {
        offset: m.offset,
        align: m.align as u32,
        memory_index: m.memory,
    }
}

/// Translates any non-Call `wasmparser::Operator` into
/// `(wasm_encoder::Instruction, canonical_ir, stack_delta, uses_memory, used_global)`.
/// Shared by both `core/shatter.rs` and `core/polymorph.rs`.
pub fn translate_non_call_operator(
    op: &Operator<'_>,
) -> AegisResult<(EncInstr<'static>, String, i32, bool, Option<u32>)> {
    use Operator as O;
    let out = match op {
        // Control flow
        O::Unreachable => (EncInstr::Unreachable, "unreachable".into(), 0, false, None),
        O::Nop => (EncInstr::Nop, "nop".into(), 0, false, None),
        O::Block { blockty } => {
            let (bt, s) = translate_block_type(*blockty)?;
            (EncInstr::Block(bt), format!("block {}", s).trim().into(), 0, false, None)
        }
        O::Loop { blockty } => {
            let (bt, s) = translate_block_type(*blockty)?;
            (EncInstr::Loop(bt), format!("loop {}", s).trim().into(), 0, false, None)
        }
        O::If { blockty } => {
            let (bt, s) = translate_block_type(*blockty)?;
            (EncInstr::If(bt), format!("if {}", s).trim().into(), -1, false, None)
        }
        O::Else => (EncInstr::Else, "else".into(), 0, false, None),
        O::End => (EncInstr::End, "end".into(), 0, false, None),
        O::Br { relative_depth } => (
            EncInstr::Br(*relative_depth),
            format!("br {}", relative_depth),
            0,
            false,
            None,
        ),
        O::BrIf { relative_depth } => (
            EncInstr::BrIf(*relative_depth),
            format!("br_if {}", relative_depth),
            -1,
            false,
            None,
        ),
        O::BrTable { targets } => {
            let mut vec_targets = Vec::new();
            for t in targets.targets() {
                vec_targets.push(
                    t.map_err(|e| AegisError::Wasm(format!("br_table target error: {}", e)))?,
                );
            }
            let def = targets.default();
            let ir = format!("br_table {:?} {}", vec_targets, def);
            (
                EncInstr::BrTable(std::borrow::Cow::Owned(vec_targets), def),
                ir,
                -1,
                false,
                None,
            )
        }
        O::Return => (EncInstr::Return, "return".into(), 0, false, None),

        // Parametric
        O::Drop => (EncInstr::Drop, "drop".into(), -1, false, None),
        O::Select => (EncInstr::Select, "select".into(), -2, false, None),
        O::TypedSelect { ty } => {
            let wvt = WasmValType::from_parser(*ty)?;
            (
                EncInstr::TypedSelect(wvt.to_encoder()),
                format!("select ({:?})", wvt).to_ascii_lowercase(),
                -2,
                false,
                None,
            )
        }

        // Variable access
        O::LocalGet { local_index } => (
            EncInstr::LocalGet(*local_index),
            format!("local.get {}", local_index),
            1,
            false,
            None,
        ),
        O::LocalSet { local_index } => (
            EncInstr::LocalSet(*local_index),
            format!("local.set {}", local_index),
            -1,
            false,
            None,
        ),
        O::LocalTee { local_index } => (
            EncInstr::LocalTee(*local_index),
            format!("local.tee {}", local_index),
            0,
            false,
            None,
        ),
        O::GlobalGet { global_index } => (
            EncInstr::GlobalGet(*global_index),
            format!("global.get {}", global_index),
            1,
            false,
            Some(*global_index),
        ),
        O::GlobalSet { global_index } => (
            EncInstr::GlobalSet(*global_index),
            format!("global.set {}", global_index),
            -1,
            false,
            Some(*global_index),
        ),

        // Memory
        O::I32Load { memarg } => (
            EncInstr::I32Load(enc_memarg(memarg)),
            format!("i32.load offset={}", memarg.offset),
            0,
            true,
            None,
        ),
        O::I64Load { memarg } => (
            EncInstr::I64Load(enc_memarg(memarg)),
            format!("i64.load offset={}", memarg.offset),
            0,
            true,
            None,
        ),
        O::F32Load { memarg } => (
            EncInstr::F32Load(enc_memarg(memarg)),
            format!("f32.load offset={}", memarg.offset),
            0,
            true,
            None,
        ),
        O::F64Load { memarg } => (
            EncInstr::F64Load(enc_memarg(memarg)),
            format!("f64.load offset={}", memarg.offset),
            0,
            true,
            None,
        ),
        O::I32Load8S { memarg } => (
            EncInstr::I32Load8S(enc_memarg(memarg)),
            format!("i32.load8_s offset={}", memarg.offset),
            0,
            true,
            None,
        ),
        O::I32Load8U { memarg } => (
            EncInstr::I32Load8U(enc_memarg(memarg)),
            format!("i32.load8_u offset={}", memarg.offset),
            0,
            true,
            None,
        ),
        O::I32Load16S { memarg } => (
            EncInstr::I32Load16S(enc_memarg(memarg)),
            format!("i32.load16_s offset={}", memarg.offset),
            0,
            true,
            None,
        ),
        O::I32Load16U { memarg } => (
            EncInstr::I32Load16U(enc_memarg(memarg)),
            format!("i32.load16_u offset={}", memarg.offset),
            0,
            true,
            None,
        ),
        O::I32Store { memarg } => (
            EncInstr::I32Store(enc_memarg(memarg)),
            format!("i32.store offset={}", memarg.offset),
            -2,
            true,
            None,
        ),
        O::I64Store { memarg } => (
            EncInstr::I64Store(enc_memarg(memarg)),
            format!("i64.store offset={}", memarg.offset),
            -2,
            true,
            None,
        ),
        O::F32Store { memarg } => (
            EncInstr::F32Store(enc_memarg(memarg)),
            format!("f32.store offset={}", memarg.offset),
            -2,
            true,
            None,
        ),
        O::F64Store { memarg } => (
            EncInstr::F64Store(enc_memarg(memarg)),
            format!("f64.store offset={}", memarg.offset),
            -2,
            true,
            None,
        ),
        O::I32Store8 { memarg } => (
            EncInstr::I32Store8(enc_memarg(memarg)),
            format!("i32.store8 offset={}", memarg.offset),
            -2,
            true,
            None,
        ),
        O::I32Store16 { memarg } => (
            EncInstr::I32Store16(enc_memarg(memarg)),
            format!("i32.store16 offset={}", memarg.offset),
            -2,
            true,
            None,
        ),
        O::MemorySize { mem, .. } => (
            EncInstr::MemorySize(*mem),
            "memory.size".into(),
            1,
            true,
            None,
        ),
        O::MemoryGrow { mem, .. } => (
            EncInstr::MemoryGrow(*mem),
            "memory.grow".into(),
            0,
            true,
            None,
        ),
        O::MemoryCopy { dst_mem, src_mem } => (
            EncInstr::MemoryCopy {
                dst_mem: *dst_mem,
                src_mem: *src_mem,
            },
            "memory.copy".into(),
            -3,
            true,
            None,
        ),
        O::MemoryFill { mem } => (
            EncInstr::MemoryFill(*mem),
            "memory.fill".into(),
            -3,
            true,
            None,
        ),

        // Constants
        O::I32Const { value } => (
            EncInstr::I32Const(*value),
            format!("i32.const {}", value),
            1,
            false,
            None,
        ),
        O::I64Const { value } => (
            EncInstr::I64Const(*value),
            format!("i64.const {}", value),
            1,
            false,
            None,
        ),
        O::F32Const { value } => {
            let v = f32::from_bits(value.bits());
            (EncInstr::F32Const(v), format!("f32.const {}", v), 1, false, None)
        }
        O::F64Const { value } => {
            let v = f64::from_bits(value.bits());
            (EncInstr::F64Const(v), format!("f64.const {}", v), 1, false, None)
        }

        // i32 comparisons
        O::I32Eqz => (EncInstr::I32Eqz, "i32.eqz".into(), 0, false, None),
        O::I32Eq => (EncInstr::I32Eq, "i32.eq".into(), -1, false, None),
        O::I32Ne => (EncInstr::I32Ne, "i32.ne".into(), -1, false, None),
        O::I32LtS => (EncInstr::I32LtS, "i32.lt_s".into(), -1, false, None),
        O::I32LtU => (EncInstr::I32LtU, "i32.lt_u".into(), -1, false, None),
        O::I32GtS => (EncInstr::I32GtS, "i32.gt_s".into(), -1, false, None),
        O::I32GtU => (EncInstr::I32GtU, "i32.gt_u".into(), -1, false, None),
        O::I32LeS => (EncInstr::I32LeS, "i32.le_s".into(), -1, false, None),
        O::I32LeU => (EncInstr::I32LeU, "i32.le_u".into(), -1, false, None),
        O::I32GeS => (EncInstr::I32GeS, "i32.ge_s".into(), -1, false, None),
        O::I32GeU => (EncInstr::I32GeU, "i32.ge_u".into(), -1, false, None),

        // i64 comparisons
        O::I64Eqz => (EncInstr::I64Eqz, "i64.eqz".into(), 0, false, None),
        O::I64Eq => (EncInstr::I64Eq, "i64.eq".into(), -1, false, None),
        O::I64Ne => (EncInstr::I64Ne, "i64.ne".into(), -1, false, None),
        O::I64LtS => (EncInstr::I64LtS, "i64.lt_s".into(), -1, false, None),
        O::I64LtU => (EncInstr::I64LtU, "i64.lt_u".into(), -1, false, None),
        O::I64GtS => (EncInstr::I64GtS, "i64.gt_s".into(), -1, false, None),
        O::I64GtU => (EncInstr::I64GtU, "i64.gt_u".into(), -1, false, None),
        O::I64LeS => (EncInstr::I64LeS, "i64.le_s".into(), -1, false, None),
        O::I64LeU => (EncInstr::I64LeU, "i64.le_u".into(), -1, false, None),
        O::I64GeS => (EncInstr::I64GeS, "i64.ge_s".into(), -1, false, None),
        O::I64GeU => (EncInstr::I64GeU, "i64.ge_u".into(), -1, false, None),

        // i32 numeric
        O::I32Clz => (EncInstr::I32Clz, "i32.clz".into(), 0, false, None),
        O::I32Ctz => (EncInstr::I32Ctz, "i32.ctz".into(), 0, false, None),
        O::I32Popcnt => (EncInstr::I32Popcnt, "i32.popcnt".into(), 0, false, None),
        O::I32Add => (EncInstr::I32Add, "i32.add".into(), -1, false, None),
        O::I32Sub => (EncInstr::I32Sub, "i32.sub".into(), -1, false, None),
        O::I32Mul => (EncInstr::I32Mul, "i32.mul".into(), -1, false, None),
        O::I32DivS => (EncInstr::I32DivS, "i32.div_s".into(), -1, false, None),
        O::I32DivU => (EncInstr::I32DivU, "i32.div_u".into(), -1, false, None),
        O::I32RemS => (EncInstr::I32RemS, "i32.rem_s".into(), -1, false, None),
        O::I32RemU => (EncInstr::I32RemU, "i32.rem_u".into(), -1, false, None),
        O::I32And => (EncInstr::I32And, "i32.and".into(), -1, false, None),
        O::I32Or => (EncInstr::I32Or, "i32.or".into(), -1, false, None),
        O::I32Xor => (EncInstr::I32Xor, "i32.xor".into(), -1, false, None),
        O::I32Shl => (EncInstr::I32Shl, "i32.shl".into(), -1, false, None),
        O::I32ShrS => (EncInstr::I32ShrS, "i32.shr_s".into(), -1, false, None),
        O::I32ShrU => (EncInstr::I32ShrU, "i32.shr_u".into(), -1, false, None),
        O::I32Rotl => (EncInstr::I32Rotl, "i32.rotl".into(), -1, false, None),
        O::I32Rotr => (EncInstr::I32Rotr, "i32.rotr".into(), -1, false, None),

        // i64 numeric
        O::I64Clz => (EncInstr::I64Clz, "i64.clz".into(), 0, false, None),
        O::I64Ctz => (EncInstr::I64Ctz, "i64.ctz".into(), 0, false, None),
        O::I64Popcnt => (EncInstr::I64Popcnt, "i64.popcnt".into(), 0, false, None),
        O::I64Add => (EncInstr::I64Add, "i64.add".into(), -1, false, None),
        O::I64Sub => (EncInstr::I64Sub, "i64.sub".into(), -1, false, None),
        O::I64Mul => (EncInstr::I64Mul, "i64.mul".into(), -1, false, None),
        O::I64DivS => (EncInstr::I64DivS, "i64.div_s".into(), -1, false, None),
        O::I64DivU => (EncInstr::I64DivU, "i64.div_u".into(), -1, false, None),
        O::I64RemS => (EncInstr::I64RemS, "i64.rem_s".into(), -1, false, None),
        O::I64RemU => (EncInstr::I64RemU, "i64.rem_u".into(), -1, false, None),
        O::I64And => (EncInstr::I64And, "i64.and".into(), -1, false, None),
        O::I64Or => (EncInstr::I64Or, "i64.or".into(), -1, false, None),
        O::I64Xor => (EncInstr::I64Xor, "i64.xor".into(), -1, false, None),
        O::I64Shl => (EncInstr::I64Shl, "i64.shl".into(), -1, false, None),
        O::I64ShrS => (EncInstr::I64ShrS, "i64.shr_s".into(), -1, false, None),
        O::I64ShrU => (EncInstr::I64ShrU, "i64.shr_u".into(), -1, false, None),
        O::I64Rotl => (EncInstr::I64Rotl, "i64.rotl".into(), -1, false, None),
        O::I64Rotr => (EncInstr::I64Rotr, "i64.rotr".into(), -1, false, None),

        // f32 / f64 arithmetic & comparisons
        O::F32Add => (EncInstr::F32Add, "f32.add".into(), -1, false, None),
        O::F32Sub => (EncInstr::F32Sub, "f32.sub".into(), -1, false, None),
        O::F32Mul => (EncInstr::F32Mul, "f32.mul".into(), -1, false, None),
        O::F32Div => (EncInstr::F32Div, "f32.div".into(), -1, false, None),
        O::F64Add => (EncInstr::F64Add, "f64.add".into(), -1, false, None),
        O::F64Sub => (EncInstr::F64Sub, "f64.sub".into(), -1, false, None),
        O::F64Mul => (EncInstr::F64Mul, "f64.mul".into(), -1, false, None),
        O::F64Div => (EncInstr::F64Div, "f64.div".into(), -1, false, None),
        O::F64Eq => (EncInstr::F64Eq, "f64.eq".into(), -1, false, None),
        O::F64Ne => (EncInstr::F64Ne, "f64.ne".into(), -1, false, None),
        O::F64Lt => (EncInstr::F64Lt, "f64.lt".into(), -1, false, None),
        O::F64Gt => (EncInstr::F64Gt, "f64.gt".into(), -1, false, None),
        O::F64Le => (EncInstr::F64Le, "f64.le".into(), -1, false, None),
        O::F64Ge => (EncInstr::F64Ge, "f64.ge".into(), -1, false, None),

        // Conversions
        O::I32WrapI64 => (EncInstr::I32WrapI64, "i32.wrap_i64".into(), 0, false, None),
        O::I64ExtendI32S => (EncInstr::I64ExtendI32S, "i64.extend_i32_s".into(), 0, false, None),
        O::I64ExtendI32U => (EncInstr::I64ExtendI32U, "i64.extend_i32_u".into(), 0, false, None),
        O::F64ConvertI32S => (EncInstr::F64ConvertI32S, "f64.convert_i32_s".into(), 0, false, None),
        O::F64ConvertI64S => (EncInstr::F64ConvertI64S, "f64.convert_i64_s".into(), 0, false, None),
        O::I32TruncF64S => (EncInstr::I32TruncF64S, "i32.trunc_f64_s".into(), 0, false, None),
        O::I64TruncF64S => (EncInstr::I64TruncF64S, "i64.trunc_f64_s".into(), 0, false, None),
        O::I32Extend8S => (EncInstr::I32Extend8S, "i32.extend8_s".into(), 0, false, None),
        O::I32Extend16S => (EncInstr::I32Extend16S, "i32.extend16_s".into(), 0, false, None),
        O::I64Extend8S => (EncInstr::I64Extend8S, "i64.extend8_s".into(), 0, false, None),
        O::I64Extend16S => (EncInstr::I64Extend16S, "i64.extend16_s".into(), 0, false, None),
        O::I64Extend32S => (EncInstr::I64Extend32S, "i64.extend32_s".into(), 0, false, None),

        other => {
            return Err(AegisError::Wasm(format!(
                "Unsupported Wasm operator during shattering: {:?}",
                other
            )));
        }
    };
    Ok(out)
}
