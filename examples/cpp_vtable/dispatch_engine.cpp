/*
 * Real C++ Virtual / Function-Pointer Dispatch Table (`call_indirect`) Example.
 *
 * Compiled with LLVM clang++ --target=wasm32, `STRATEGIES` has external mutable linkage
 * so LLVM emits a genuine WebAssembly Table + Element section and `call_indirect` opcode.
 * Aegis-Graph shatters every table slot into keyed opaque Layer-2 encrypted edges
 * (`tbl_<sha256>`) and confines the highest IP-density strategy kernel to the CA Enclave!
 */
#include <stdint.h>

typedef int32_t (*StrategyFn)(int32_t capital, int32_t volatility);

__attribute__((noinline))
int32_t strategy_conservative(int32_t capital, int32_t volatility) {
    int32_t base = (capital * 102) / 100;
    return base - (volatility * 3);
}

__attribute__((noinline))
int32_t strategy_balanced(int32_t capital, int32_t volatility) {
    int32_t base = (capital * 108) / 100;
    return base - (volatility * 7);
}

__attribute__((noinline))
int32_t strategy_aggressive(int32_t capital, int32_t volatility) {
    int32_t base = (capital * 119) / 100;
    int32_t risk = (volatility * volatility) / 10;
    return base - risk;
}

__attribute__((noinline))
int32_t strategy_crisis_hedge(int32_t capital, int32_t volatility) {
    int32_t hedge = ((capital ^ (volatility * 53)) & 0x3FFF) + (capital / 20);
    return (capital - (volatility * 2)) + (hedge % 499);
}

// External mutable function-pointer table prevents LLVM -O2 devirtualization and emits
// a genuine Wasm Element Table + `call_indirect` instruction!
StrategyFn STRATEGIES[4] = {
    strategy_conservative,
    strategy_balanced,
    strategy_aggressive,
    strategy_crisis_hedge,
};

extern "C" {

__attribute__((export_name("dispatch_strategy")))
int32_t dispatch_strategy(int32_t strategy_id, int32_t capital, int32_t volatility) {
    if (strategy_id < 0 || strategy_id > 3) {
        return -1;
    }
    StrategyFn fn = STRATEGIES[strategy_id];
    return fn(capital, volatility);
}

} // extern "C"
