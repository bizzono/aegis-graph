// Multi-function TypeScript / AssemblyScript Wasm target for Aegis-Graph protection.
//
// Protect directly:
//   aegis protect --input examples/ts_risk/risk_engine.ts --output risk_engine.aegis

function clampExposure(exposure: number): number {
  if (exposure < 0) {
    return 0;
  }
  if (exposure > 500000) {
    return 500000;
  }
  return exposure;
}

function volatilityWeight(volIndex: number): number {
  if (volIndex >= 80) {
    return 150;
  }
  if (volIndex >= 40) {
    return 120;
  }
  return 100;
}

function parityTag(value: number, seed: number): number {
  return ((value ^ (seed * 13)) + 11) % 73;
}

export function compute_risk_score(exposure: number, volIndex: number): number {
  const clamped = clampExposure(exposure);
  const weight = volatilityWeight(volIndex);
  const weighted = (clamped * weight) / 100;
  const tag = parityTag(weighted, volIndex);
  return weighted + tag;
}
