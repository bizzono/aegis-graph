//! Multi-function Rust WebAssembly target for Aegis-Graph protection.
//!
//! Compile standalone:
//!   rustc --crate-type=cdylib --target=wasm32-unknown-unknown -C opt-level=2 examples/rust_vault/src/lib.rs -o vault.wasm
//! Or protect directly:
//!   aegis protect --input examples/rust_vault/src/lib.rs --output vault.aegis

#[inline(never)]
fn validate_deposit(amount: i32, risk_bps: i32) -> i32 {
    if amount <= 0 || risk_bps < 0 || risk_bps > 10_000 {
        0
    } else {
        1
    }
}

#[inline(never)]
fn compute_tier_multiplier(amount: i32) -> i32 {
    if amount >= 50_000 {
        125
    } else if amount >= 10_000 {
        112
    } else {
        100
    }
}

#[inline(never)]
fn mix_integrity_tag(base: i32, salt: i32) -> i32 {
    let x = (base ^ (salt.wrapping_mul(31))).wrapping_add(17);
    (x & 0x0FFF) % 97
}

#[inline(never)]
fn apply_risk_haircut(gross: i32, risk_bps: i32) -> i32 {
    let keep_bps = 10_000 - risk_bps;
    (gross.wrapping_mul(keep_bps)) / 10_000
}

#[no_mangle]
pub extern "C" fn evaluate_vault_score(amount: i32, risk_bps: i32) -> i32 {
    if validate_deposit(amount, risk_bps) == 0 {
        return -1;
    }
    let mult = compute_tier_multiplier(amount);
    let gross = (amount.wrapping_mul(mult)) / 100;
    let net = apply_risk_haircut(gross, risk_bps);
    let tag = mix_integrity_tag(net, risk_bps);
    net.wrapping_add(tag)
}

#[no_mangle]
pub extern "C" fn compute_batch_audit(a: i32, b: i32, risk_bps: i32) -> i32 {
    let s1 = evaluate_vault_score(a, risk_bps);
    let s2 = evaluate_vault_score(b, risk_bps);
    mix_integrity_tag(s1.wrapping_add(s2), a ^ b)
}
