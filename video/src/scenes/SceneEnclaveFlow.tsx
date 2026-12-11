import React from "react";
import { interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import {
  BackgroundGrid,
  COLORS,
  CrownIcon,
  FONT_MONO,
  FONT_SANS,
  HeaderBar,
  LockIcon,
  ShieldIcon,
} from "../theme";

export const SceneEnclaveFlow: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const leftIn = spring({ frame, fps, config: { damping: 15 } });
  const rpcFly = interpolate(frame, [35, 78], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const returnFly = interpolate(frame, [95, 130], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const wipeProg = interpolate(frame, [130, 165], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  const leaseToggle = Math.floor(frame / 45) % 2 === 0;
  const polyExpr = leaseToggle
    ? "i32.const 0x5D2F · i32.const 0x7A3F · i32.xor  ; == 10000"
    : "i32.const 0x05A2 · i32.const 0x216E · i32.add  ; == 10000";
  const polyHash = leaseToggle ? "sha256:8f2c9a14..." : "sha256:3d91e4b7...";

  return (
    <div style={{ width: "100%", height: "100%", position: "relative", overflow: "hidden" }}>
      <BackgroundGrid accent={COLORS.cyan} />
      <HeaderBar
        stepTag="04 · RUNTIME JIT"
        title="Polymorphic Single-Function JIT + Remote Crown-Jewel Enclave"
        accent={COLORS.cyan}
        rightBadge="TEE Sealed · mlock · 0% Overlap"
      />

      <div
        style={{
          display: "flex",
          alignItems: "stretch",
          gap: 20,
          padding: "14px 44px",
          position: "relative",
          zIndex: 5,
          opacity: leftIn,
        }}
      >
        {/* Left: Untrusted Runtime Host */}
        <div
          style={{
            flex: 1.15,
            borderRadius: 16,
            backgroundColor: COLORS.bgCard,
            border: `1.5px solid ${COLORS.borderCyan}`,
            padding: 20,
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
            height: 455,
          }}
        >
          <div>
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                marginBottom: 14,
              }}
            >
              <span style={{ fontFamily: FONT_SANS, fontSize: 18, fontWeight: 800, color: COLORS.cyan }}>
                RUNTIME HOST (wasmtime JIT)
              </span>
              <span
                style={{
                  fontFamily: FONT_MONO,
                  fontSize: 12,
                  color: COLORS.emerald,
                  padding: "3px 8px",
                  borderRadius: 6,
                  backgroundColor: `${COLORS.emerald}20`,
                }}
              >
                role=runtime · TEE Quoted
              </span>
            </div>

            {/* Polymorphic Box */}
            <div
              style={{
                padding: 14,
                borderRadius: 12,
                backgroundColor: "#060B18",
                border: `1px solid ${COLORS.violet}66`,
                marginBottom: 14,
              }}
            >
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  fontFamily: FONT_MONO,
                  fontSize: 12.5,
                  color: COLORS.violet,
                  fontWeight: 700,
                  marginBottom: 8,
                }}
              >
                <span>PER-LEASE POLYMORPHIC MUTATOR</span>
                <span>{leaseToggle ? "LEASE #1" : "LEASE #2"} · {polyHash}</span>
              </div>
              <div style={{ fontFamily: FONT_MONO, fontSize: 13, color: "#E2E8F0", lineHeight: 1.6 }}>
                <div>
                  <span style={{ color: COLORS.textDim }}>Original:</span>{" "}
                  <span style={{ textDecoration: "line-through", color: COLORS.red }}>
                    i32.const 10000
                  </span>
                </div>
                <div style={{ color: COLORS.cyan, fontWeight: 700 }}>{polyExpr}</div>
                <div style={{ color: COLORS.textMuted, fontSize: 12 }}>
                  + Edge slots permuted · Locals shuffled · Chaff injected (0% Hash Overlap)
                </div>
              </div>
            </div>

            {/* SecurePage Memory Wipe Visualization */}
            <div
              style={{
                padding: 14,
                borderRadius: 12,
                backgroundColor: "#060B18",
                border: `1px solid ${wipeProg > 0.3 ? COLORS.emerald : COLORS.borderCyan}`,
              }}
            >
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  fontFamily: FONT_MONO,
                  fontSize: 12.5,
                  marginBottom: 8,
                }}
              >
                <span style={{ color: COLORS.cyan, fontWeight: 700, whiteSpace: "nowrap" }}>
                  SecurePage (mlock + MADV_DONTDUMP)
                </span>
                <span
                  style={{
                    color: wipeProg > 0.3 ? COLORS.emerald : COLORS.amber,
                    fontWeight: 800,
                    whiteSpace: "nowrap",
                  }}
                >
                  {wipeProg > 0.3 ? "FRAME ZEROIZED" : "1 ACTIVE FRAME"}
                </span>
              </div>
              <div
                style={{
                  fontFamily: FONT_MONO,
                  fontSize: 13,
                  letterSpacing: "0.08em",
                  color: wipeProg > 0.5 ? COLORS.emerald : "#CBD5E1",
                }}
              >
                {wipeProg > 0.5
                  ? "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 (229,376 B WIPED)"
                  : "41 AF BA 02 41 BF F4 01 73 20 00 6C 10 00 0B 00 (SINGLE FRAME)"}
              </div>
            </div>
          </div>

          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              gap: 12,
              padding: "10px 14px",
              borderRadius: 10,
              backgroundColor: `${COLORS.cyan}14`,
              border: `1px solid ${COLORS.borderCyan}`,
              fontFamily: FONT_MONO,
              fontSize: 12,
              color: "#CFFAFE",
            }}
          >
            <span style={{ whiteSpace: "nowrap" }}>Unsealed via Ephemeral P-256 TEE Key</span>
            <span style={{ fontWeight: 800, whiteSpace: "nowrap", color: COLORS.cyan }}>FULL BINARY NEVER IN RAM</span>
          </div>
        </div>

        {/* Center mTLS Network Channel */}
        <div
          style={{
            width: 170,
            display: "flex",
            flexDirection: "column",
            justifyContent: "center",
            alignItems: "center",
            gap: 24,
          }}
        >
          {/* Request packet: Host -> Enclave */}
          <div style={{ width: "100%", textAlign: "center" }}>
            <div style={{ fontFamily: FONT_MONO, fontSize: 11.5, color: COLORS.amber, fontWeight: 700 }}>
              POST /v1/enclave/exec
            </div>
            <div style={{ fontFamily: FONT_MONO, fontSize: 11, color: COLORS.textMuted, marginBottom: 6 }}>
              args: (27020, 350)
            </div>
            <svg width="166" height="22" viewBox="0 0 166 22">
              <line x1="6" y1="11" x2="148" y2="11" stroke={`${COLORS.amber}55`} strokeWidth="3" />
              <circle cx={10 + rpcFly * 136} cy="11" r="6" fill={COLORS.amber} />
              <polygon points="146,5 162,11 146,17" fill={COLORS.amber} />
            </svg>
          </div>

          <div
            style={{
              padding: "6px 12px",
              borderRadius: 999,
              border: `1px solid ${COLORS.borderCyan}`,
              backgroundColor: COLORS.bgCard,
              fontFamily: FONT_MONO,
              fontSize: 11.5,
              color: COLORS.cyan,
              display: "flex",
              alignItems: "center",
              gap: 6,
            }}
          >
            <LockIcon size={13} color={COLORS.cyan} />
            mTLS + TEE
          </div>

          {/* Response packet: Enclave -> Host */}
          <div style={{ width: "100%", textAlign: "center" }}>
            <svg width="166" height="22" viewBox="0 0 166 22">
              <line x1="18" y1="11" x2="160" y2="11" stroke={`${COLORS.emerald}55`} strokeWidth="3" />
              <circle cx={156 - returnFly * 136} cy="11" r="6" fill={COLORS.emerald} />
              <polygon points="20,5 4,11 20,17" fill={COLORS.emerald} />
            </svg>
            <div style={{ fontFamily: FONT_MONO, fontSize: 12, color: COLORS.emerald, fontWeight: 800, marginTop: 4 }}>
              scalar: 27073
            </div>
            <div style={{ fontFamily: FONT_MONO, fontSize: 10.5, color: "#A7F3D0" }}>
              0B bytecode sent!
            </div>
          </div>
        </div>

        {/* Right: CA Remote Crown-Jewel Enclave */}
        <div
          style={{
            flex: 0.95,
            borderRadius: 16,
            backgroundColor: COLORS.bgCard,
            border: `2px solid ${COLORS.amber}`,
            padding: 20,
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
            height: 455,
            boxShadow: `0 0 36px ${COLORS.amber}20`,
          }}
        >
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 14 }}>
              <CrownIcon size={24} color={COLORS.amber} />
              <span style={{ fontFamily: FONT_SANS, fontSize: 18, fontWeight: 800, color: COLORS.amber }}>
                CA CROWN-JEWEL ENCLAVE
              </span>
            </div>

            <div
              style={{
                padding: 14,
                borderRadius: 12,
                backgroundColor: "#060B18",
                border: `1px solid ${COLORS.amber}66`,
                fontFamily: FONT_MONO,
                fontSize: 12.5,
                lineHeight: 1.7,
                color: "#FEF3C7",
                marginBottom: 14,
              }}
            >
              <div>1. Verify mTLS cert + CRL/OCSP ✓</div>
              <div>2. Verify signed TEE quote ✓</div>
              <div>3. Unwrap Crown Jewel in SecurePage ✓</div>
              <div>4. Run fuel-metered Wasmtime (fuel=20) ✓</div>
              <div>5. Zeroize page &amp; return scalar ONLY ✓</div>
            </div>

            <div
              style={{
                padding: 14,
                borderRadius: 12,
                backgroundColor: `${COLORS.emerald}14`,
                border: `1px solid ${COLORS.emerald}66`,
                display: "flex",
                alignItems: "center",
                gap: 10,
              }}
            >
              <ShieldIcon size={24} color={COLORS.emerald} />
              <div style={{ fontFamily: FONT_SANS, fontSize: 13.5, color: "#D1FAE5" }}>
                Even a <strong>root attacker</strong> dumping 100% of runtime RAM gets{" "}
                <strong style={{ color: COLORS.amber }}>0 bytes</strong> of Crown-Jewel IP.
              </div>
            </div>
          </div>

          <div
            style={{
              padding: "10px 14px",
              borderRadius: 10,
              backgroundColor: `${COLORS.amber}1A`,
              border: `1px solid ${COLORS.amber}88`,
              fontFamily: FONT_MONO,
              fontSize: 12.5,
              color: COLORS.amber,
              textAlign: "center",
              fontWeight: 700,
            }}
          >
            51.7 ms End-to-End · WASI + vtable Ready
          </div>
        </div>
      </div>

      {/* Bottom Languages Strip */}
      <div
        style={{
          position: "absolute",
          bottom: 24,
          left: 44,
          right: 44,
          padding: "12px 20px",
          borderRadius: 12,
          backgroundColor: "rgba(15,23,42,0.88)",
          border: `1px solid ${COLORS.border}`,
          display: "flex",
          justifyContent: "space-between",
          fontFamily: FONT_MONO,
          fontSize: 13.5,
          color: COLORS.text,
        }}
      >
        <span>TARGETS: Rust · C · C++ (vtable) · Go · Python · TypeScript · WASI</span>
        <span style={{ color: COLORS.emerald, fontWeight: 800 }}>48 / 48 UNICORN CASES VERIFIED</span>
      </div>
    </div>
  );
};
