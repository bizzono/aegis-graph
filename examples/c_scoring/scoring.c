/*
 * Multi-function C WebAssembly target for Aegis-Graph protection.
 *
 * Compile with LLVM clang + wasm-ld:
 *   clang --target=wasm32 -O2 -nostdlib -Wl,--no-entry -Wl,--export-all examples/c_scoring/scoring.c -o scoring.wasm
 * Or protect directly:
 *   aegis protect --input examples/c_scoring/scoring.c --output scoring.aegis
 */

__attribute__((noinline))
int normalize_amount(int amount) {
    if (amount < 0) {
        return 0;
    }
    if (amount > 1000000) {
        return 1000000;
    }
    return amount;
}

__attribute__((noinline))
int velocity_penalty(int tx_count) {
    if (tx_count <= 3) {
        return 0;
    }
    return (tx_count - 3) * 145;
}

__attribute__((noinline))
int checksum_fold(int a, int b) {
    int mixed = (a ^ (b * 17)) + 29;
    return (mixed & 0x7FF) % 89;
}

__attribute__((export_name("score_transaction")))
int score_transaction(int amount, int tx_count) {
    int norm = normalize_amount(amount);
    int pen = velocity_penalty(tx_count);
    int base = (norm / 10) - pen;
    if (base < 0) {
        base = 0;
    }
    int fold = checksum_fold(base, tx_count);
    return base + fold;
}
