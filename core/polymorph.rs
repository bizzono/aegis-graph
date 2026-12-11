//! Semantics-Preserving Per-Lease Polymorphic Wasm Bytecode Mutator.
//!
//! Defeats cross-lease memory scraping, binary diffing, constant signature scanning,
//! and LLM decompiler pattern-matching by transforming every leased Wasm function body
//! using a fresh per-lease cryptographic seed:
//!   1. Edge import slot permutation (`call 0` in Lease 1 != `call 0` in Lease 2)
//!   2. Algebraic constant blinding (`i32.const C` -> `(C ^ m) ^ m` / `(C - k) + k`)
//!   3. Stack-neutral algebraic identity & opaque-zero dead-branch chaff injection
//!   4. Non-parameter local variable slot shuffling with decoy local padding

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};
use wasm_encoder::{BlockType as EncBlockType, Encode, Function as EncFunction, Instruction as EncInstr};
use wasmparser::{BinaryReader, FunctionBody, Operator};

use crate::bundle::{sha256_hex, FunctionBodyPayload, FunctionSignaturePayload, WasmValType};
use crate::shatter::translate_non_call_operator;
use crate::{AegisError, AegisResult};

/// Telemetry and mutated body produced for a single ephemeral JIT lease.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolymorphicBodyResult {
    pub mutated_body_wasm_b64: String,
    pub permuted_edge_slots: Vec<String>,
    pub mutated_body_sha256: String,
    pub original_body_sha256: String,
    pub constants_blinded: usize,
    pub chaff_ops_injected: usize,
    pub edge_slots_permuted: bool,
    pub original_op_count: usize,
    pub mutated_op_count: usize,
    pub polymorph_seed_prefix: String,
}

/// Applies semantics-preserving polymorphic mutations to a single shattered Wasm function body
/// keyed by a fresh 32-byte per-lease seed.
///
/// `num_external_imports`: count of fixed external imports (e.g. WASI) placed BEFORE edge slots.
/// `num_indirect_slots`: count of `aegis_indirect` trampoline slots placed AFTER edge slots.
pub fn polymorph_function_body(
    body: &FunctionBodyPayload,
    sig: &FunctionSignaturePayload,
    seed: [u8; 32],
    num_external_imports: u32,
) -> AegisResult<PolymorphicBodyResult> {
    let mut rng = StdRng::from_seed(seed);

    let raw_encoded = B64
        .decode(&body.rewritten_body_wasm_b64)
        .map_err(|e| AegisError::Wasm(format!("Invalid rewritten body base64: {}", e)))?;
    let original_body_sha256 = sha256_hex(&raw_encoded);

    // raw_encoded is `uleb128(body_size) || locals || operators`.
    let mut reader = BinaryReader::new(&raw_encoded, 0);
    let body_size = reader
        .read_var_u32()
        .map_err(|e| AegisError::Wasm(format!("Failed reading body size: {}", e)))? as usize;
    let body_start = reader.original_position();
    if body_start + body_size > raw_encoded.len() {
        return Err(AegisError::Wasm(
            "Truncated function body in polymorph pass".into(),
        ));
    }
    let fn_body = FunctionBody::new(BinaryReader::new(
        &raw_encoded[body_start..body_start + body_size],
        0,
    ));

    // 1. Parse original locals and expand individual non-param local types for permutation.
    let mut flat_non_param_locals: Vec<WasmValType> = Vec::new();
    let locals_reader = fn_body
        .get_locals_reader()
        .map_err(|e| AegisError::Wasm(format!("Polymorph locals parse error: {}", e)))?;
    for entry in locals_reader {
        let (count, vt) =
            entry.map_err(|e| AegisError::Wasm(format!("Polymorph local entry error: {}", e)))?;
        let wvt = WasmValType::from_parser(vt)?;
        for _ in 0..count {
            flat_non_param_locals.push(wvt);
        }
    }

    // Add 1..=3 decoy i32 locals and randomly shuffle all non-param local slots!
    let num_params = sig.params.len() as u32;
    let decoy_count: usize = rng.gen_range(1..=3);
    let orig_local_count = flat_non_param_locals.len();
    let total_non_param = orig_local_count + decoy_count;

    let mut perm_indices: Vec<usize> = (0..total_non_param).collect();
    perm_indices.shuffle(&mut rng);

    // Map old non-param slot i -> new non-param slot perm_indices[i]
    let mut new_local_types = vec![WasmValType::I32; total_non_param];
    for (old_i, vt) in flat_non_param_locals.iter().enumerate() {
        new_local_types[perm_indices[old_i]] = *vt;
    }

    let remap_local = |idx: u32| -> u32 {
        if idx < num_params {
            idx
        } else {
            let old_rel = (idx - num_params) as usize;
            if old_rel < orig_local_count {
                num_params + (perm_indices[old_rel] as u32)
            } else {
                idx
            }
        }
    };

    // 2. Permute outgoing Layer-2 edge slots (`num_external_imports .. num_external_imports + edge_count`).
    let edge_count = body.edge_slots.len();
    let mut edge_perm: Vec<usize> = (0..edge_count).collect();
    if edge_count > 1 {
        edge_perm.shuffle(&mut rng);
    }
    // inv_edge_perm[old_slot] = new_slot; permuted_edge_slots[new_slot] = old edge_id
    let mut inv_edge_perm = vec![0usize; edge_count];
    let mut permuted_edge_slots = vec![String::new(); edge_count];
    for (new_slot, &old_slot) in edge_perm.iter().enumerate() {
        inv_edge_perm[old_slot] = new_slot;
        permuted_edge_slots[new_slot] = body.edge_slots[old_slot].clone();
    }
    let edge_slots_permuted = edge_count > 1 && edge_perm.iter().enumerate().any(|(i, &p)| i != p);

    // 3. Parse operators and emit semantics-preserving mutated Wasm bytecode.
    let mut ops_reader = fn_body
        .get_operators_reader()
        .map_err(|e| AegisError::Wasm(format!("Polymorph operators reader error: {}", e)))?;
    let mut orig_ops = Vec::new();
    while !ops_reader.eof() {
        orig_ops.push(
            ops_reader
                .read()
                .map_err(|e| AegisError::Wasm(format!("Polymorph operator read error: {}", e)))?,
        );
    }
    let original_op_count = orig_ops.len();

    let enc_locals: Vec<(u32, wasm_encoder::ValType)> = new_local_types
        .iter()
        .map(|vt| (1u32, vt.to_encoder()))
        .collect();
    let mut enc_fn = EncFunction::new(enc_locals);

    let mut constants_blinded = 0usize;
    let mut chaff_ops_injected = 0usize;
    let mut mutated_op_count = 0usize;

    // Optional stack-neutral opaque-zero dead guard right at function entry (breaks entry hash/CFG).
    if rng.gen_bool(0.85) {
        let mask: i32 = rng.gen();
        enc_fn.instruction(&EncInstr::I32Const(mask));
        enc_fn.instruction(&EncInstr::I32Const(mask));
        enc_fn.instruction(&EncInstr::I32Xor); // always 0
        enc_fn.instruction(&EncInstr::If(EncBlockType::Empty));
        enc_fn.instruction(&EncInstr::Nop);
        enc_fn.instruction(&EncInstr::End);
        chaff_ops_injected += 6;
        mutated_op_count += 6;
    }

    for op in &orig_ops {
        match op {
            Operator::Call { function_index } => {
                let fidx = *function_index;
                let mapped_idx = if fidx >= num_external_imports
                    && ((fidx - num_external_imports) as usize) < edge_count
                {
                    let old_edge_slot = (fidx - num_external_imports) as usize;
                    num_external_imports + (inv_edge_perm[old_edge_slot] as u32)
                } else {
                    // External import (WASI) or indirect trampoline slot stays at its assigned slot.
                    fidx
                };
                enc_fn.instruction(&EncInstr::Call(mapped_idx));
                mutated_op_count += 1;
            }
            Operator::LocalGet { local_index } => {
                enc_fn.instruction(&EncInstr::LocalGet(remap_local(*local_index)));
                mutated_op_count += 1;
            }
            Operator::LocalSet { local_index } => {
                enc_fn.instruction(&EncInstr::LocalSet(remap_local(*local_index)));
                mutated_op_count += 1;
            }
            Operator::LocalTee { local_index } => {
                enc_fn.instruction(&EncInstr::LocalTee(remap_local(*local_index)));
                mutated_op_count += 1;
            }
            Operator::I32Const { value } => {
                // Algebraically blind constants so literal constants never survive in leased memory!
                let variant: u8 = rng.gen_range(0..3);
                let mask: i32 = rng.gen();
                match variant {
                    0 => {
                        // (value ^ mask) ^ mask == value
                        enc_fn.instruction(&EncInstr::I32Const(value ^ mask));
                        enc_fn.instruction(&EncInstr::I32Const(mask));
                        enc_fn.instruction(&EncInstr::I32Xor);
                    }
                    1 => {
                        // (value - mask) + mask == value (mod 2^32)
                        enc_fn.instruction(&EncInstr::I32Const(value.wrapping_sub(mask)));
                        enc_fn.instruction(&EncInstr::I32Const(mask));
                        enc_fn.instruction(&EncInstr::I32Add);
                    }
                    _ => {
                        // (value + mask) - mask == value (mod 2^32)
                        enc_fn.instruction(&EncInstr::I32Const(value.wrapping_add(mask)));
                        enc_fn.instruction(&EncInstr::I32Const(mask));
                        enc_fn.instruction(&EncInstr::I32Sub);
                    }
                }
                constants_blinded += 1;
                mutated_op_count += 3;
            }
            other => {
                let (enc_instr, _, _, _, _) = translate_non_call_operator(other)?;
                enc_fn.instruction(&enc_instr);
                mutated_op_count += 1;

                // Inject randomized stack-neutral i32 algebraic identity chaff after i32 arithmetic/bitwise ops.
                let is_i32_producer = matches!(
                    other,
                    Operator::I32Add
                        | Operator::I32Sub
                        | Operator::I32Mul
                        | Operator::I32Xor
                        | Operator::I32And
                        | Operator::I32Or
                );
                if is_i32_producer && rng.gen_bool(0.55) {
                    let k: i32 = rng.gen();
                    if rng.gen_bool(0.5) {
                        enc_fn.instruction(&EncInstr::I32Const(k));
                        enc_fn.instruction(&EncInstr::I32Xor);
                        enc_fn.instruction(&EncInstr::I32Const(k));
                        enc_fn.instruction(&EncInstr::I32Xor);
                    } else {
                        enc_fn.instruction(&EncInstr::I32Const(k));
                        enc_fn.instruction(&EncInstr::I32Add);
                        enc_fn.instruction(&EncInstr::I32Const(k));
                        enc_fn.instruction(&EncInstr::I32Sub);
                    }
                    chaff_ops_injected += 4;
                    mutated_op_count += 4;
                }
            }
        }
    }

    let mut mutated_bytes = Vec::new();
    enc_fn.encode(&mut mutated_bytes);
    let mutated_body_sha256 = sha256_hex(&mutated_bytes);

    Ok(PolymorphicBodyResult {
        mutated_body_wasm_b64: B64.encode(&mutated_bytes),
        permuted_edge_slots,
        mutated_body_sha256,
        original_body_sha256,
        constants_blinded,
        chaff_ops_injected,
        edge_slots_permuted,
        original_op_count,
        mutated_op_count,
        polymorph_seed_prefix: hex::encode(&seed[..8]),
    })
}
