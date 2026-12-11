/*
 * Multi-function C++ WebAssembly target for Aegis-Graph protection.
 *
 * Demonstrates real C++ namespaces, constexpr constants, templates, and
 * non-inlined multi-hop call graphs compiled with LLVM clang++ --target=wasm32.
 */
#include <stdint.h>

namespace aegis_cipher {

constexpr int32_t MAX_ROUNDS = 8;
constexpr int32_t MIN_ROUNDS = 1;

template <typename T>
__attribute__((noinline))
T clamp_val(T v, T lo, T hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

__attribute__((noinline))
int32_t feistel_round(int32_t state, int32_t key, int32_t round_idx) {
    uint32_t u = static_cast<uint32_t>(state);
    uint32_t k = static_cast<uint32_t>(key + (round_idx * 2654435761u));
    uint32_t rot = (u << 5) | (u >> 27);
    uint32_t mixed = (rot ^ k) + (u >> 3);
    return static_cast<int32_t>(mixed & 0x7FFFFFFFu);
}

__attribute__((noinline))
int32_t fold_mac(int32_t acc, int32_t seed) {
    int32_t diff = acc ^ (seed * 37);
    if (diff < 0) {
        diff = -(diff + 1);
    }
    return (diff % 9973) + 1;
}

} // namespace aegis_cipher

extern "C" {

__attribute__((export_name("seal_token")))
int32_t seal_token(int32_t payload, int32_t key, int32_t rounds) {
    int32_t r = aegis_cipher::clamp_val<int32_t>(rounds, aegis_cipher::MIN_ROUNDS, aegis_cipher::MAX_ROUNDS);
    int32_t state = payload ^ key;
    for (int32_t i = 0; i < r; ++i) {
        state = aegis_cipher::feistel_round(state, key, i);
    }
    return aegis_cipher::fold_mac(state, payload);
}

} // extern "C"
