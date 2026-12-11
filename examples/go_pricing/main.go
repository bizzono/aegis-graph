package main

// Multi-function Go WebAssembly target for Aegis-Graph protection.
//
// Compile with TinyGo (if installed):
//   tinygo build -o pricing.wasm -target=wasm-unknown examples/go_pricing/main.go
// Or protect directly (auto-compiles via TinyGo or Go stdlib go/ast Wasm emitter):
//   aegis protect --input examples/go_pricing/main.go --output pricing.aegis

//go:noinline
func baseNotional(units int32, unitPrice int32) int32 {
	if units <= 0 {
		return 0
	}
	if unitPrice <= 0 {
		return 0
	}
	return units * unitPrice
}

//go:noinline
func spreadAdjustment(notional int32, spreadBps int32) int32 {
	if spreadBps < 0 {
		return 0
	}
	return (notional * spreadBps) / 10000
}

//go:noinline
func feeRebate(notional int32) int32 {
	if notional >= 100000 {
		return 250
	}
	if notional >= 25000 {
		return 100
	}
	return 25
}

//go:noinline
func quoteChecksum(net int32, spreadBps int32) int32 {
	mixed := (net ^ (spreadBps * 19)) + 7
	if mixed < 0 {
		mixed = 0 - mixed
	}
	return mixed % 61
}

//go:wasmexport quote_price
func quotePrice(units int32, unitPrice int32, spreadBps int32) int32 {
	notional := baseNotional(units, unitPrice)
	if notional == 0 {
		return -1
	}
	spread := spreadAdjustment(notional, spreadBps)
	rebate := feeRebate(notional)
	net := notional + spread - rebate
	tag := quoteChecksum(net, spreadBps)
	return net + tag
}

func main() {
	_ = quotePrice(100, 45, 30)
}
