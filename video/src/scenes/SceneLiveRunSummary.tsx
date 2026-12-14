import React from "react";
import { spring, useCurrentFrame, useVideoConfig } from "remotion";
import {
  BackgroundGrid,
  COLORS,
  FONT_MONO,
  FONT_SANS,
  HeaderBar,
  ShieldIcon,
} from "../theme";

export const SceneLiveRunSummary: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const topIn = spring({ frame, fps, config: { damping: 15 } });
  const bottomIn = spring({ frame: Math.max(0, frame - 18), fps, config: { damping: 14 } });

  const stats = [
    { label: "Ghidra / Offline AI", value: "0.0%", sub: "7.98 b/B · 0 Keys", color: COLORS.emerald },
    { label: "Crown Jewels on Host", value: "0 Bytes", sub: "CA Remote Enclave", color: COLORS.amber },
    { label: "Cross-Lease Overlap", value: "0.0%", sub: "Polymorphic JIT", color: COLORS.cyan },
    { label: "Authorized Auditor", value: "100%", sub: "role=auditor · GNN=1.0", color: COLORS.violet },
  ];

  return (
    <div style={{ width: "100%", height: "100%", position: "relative", overflow: "hidden" }}>
      <BackgroundGrid accent={COLORS.cyan} />
      <HeaderBar
        stepTag="04 · EXECUTES LIVE"
        title="Same Result via mTLS Polymorphic JIT + Remote Crown-Jewel Enclave"
        accent={COLORS.cyan}
        rightBadge="aegis run · 0% IP Exposure"
      />

      <div
        style={{
          padding: "16px 44px",
          display: "flex",
          flexDirection: "column",
          gap: 24,
          position: "relative",
          zIndex: 5,
        }}
      >
        {/* Top Row: Live Execution Terminal + 4 Stat Cards */}
        <div
          style={{
            display: "flex",
            gap: 20,
            opacity: topIn,
            transform: `translateY(${(1 - topIn) * 16}px)`,
          }}
        >
          {/* Real aegis run output */}
          <div
            style={{
              flex: 1.25,
              borderRadius: 16,
              backgroundColor: COLORS.bgCard,
              border: `1.5px solid ${COLORS.borderCyan}`,
              padding: 18,
              boxShadow: `0 0 28px ${COLORS.cyan}1A`,
            }}
          >
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                marginBottom: 10,
              }}
            >
              <span style={{ fontFamily: FONT_MONO, fontSize: 13.5, fontWeight: 800, color: COLORS.cyan }}>
                LIVE mTLS EXECUTION (IDENTICAL OUTPUT)
              </span>
              <span
                style={{
                  fontFamily: FONT_MONO,
                  fontSize: 11.5,
                  color: COLORS.emerald,
                  backgroundColor: `${COLORS.emerald}20`,
                  padding: "3px 8px",
                  borderRadius: 6,
                  fontWeight: 800,
                }}
              >
                VERIFIED RELEASE BUILD
              </span>
            </div>

            <div
              style={{
                backgroundColor: "#060B18",
                borderRadius: 10,
                padding: "12px 14px",
                border: `1px solid ${COLORS.border}`,
                fontFamily: FONT_MONO,
                fontSize: 12.4,
                lineHeight: 1.62,
                color: "#E2E8F0",
              }}
            >
              <div>
                <span style={{ color: COLORS.emerald }}>$</span> aegis run --bundle rust_vault.aegis --func evaluate_vault_score --args 25000,350
              </div>
              <div style={{ color: COLORS.emerald, fontWeight: 800, marginTop: 6 }}>
                Aegis JIT Execution Succeeded:
              </div>
              <div>
                <span style={{ color: COLORS.textDim }}>  result                    :</span>{" "}
                <span style={{ color: COLORS.emerald, fontWeight: 800 }}>[&quot;27073&quot;]</span>{" "}
                <span style={{ color: COLORS.textMuted }}>(matches unprotected binary)</span>
              </div>
              <div>
                <span style={{ color: COLORS.textDim }}>  crown_jewel_enclave_calls :</span>{" "}
                <span style={{ color: COLORS.amber, fontWeight: 700 }}>2</span> (executed remotely on CA)
              </div>
              <div>
                <span style={{ color: COLORS.textDim }}>  polymorphic_frames        :</span>{" "}
                <span style={{ color: COLORS.cyan, fontWeight: 700 }}>3</span> (constants_blinded=9, chaff_ops=22)
              </div>
              <div>
                <span style={{ color: COLORS.textDim }}>  secure_pages_wiped        :</span>{" "}
                <span style={{ color: COLORS.violet, fontWeight: 700 }}>14</span> (229,376 B mlock zeroized)
              </div>
            </div>
          </div>

          {/* 2x2 Metric Grid */}
          <div style={{ flex: 0.9, display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
            {stats.map((s) => (
              <div
                key={s.label}
                style={{
                  borderRadius: 14,
                  backgroundColor: COLORS.bgCard,
                  border: `1.5px solid ${s.color}77`,
                  padding: "16px 14px",
                  display: "flex",
                  flexDirection: "column",
                  justifyContent: "center",
                  textAlign: "center",
                  boxShadow: `0 0 22px ${s.color}18`,
                }}
              >
                <div style={{ fontFamily: FONT_MONO, fontSize: 30, fontWeight: 900, color: s.color }}>
                  {s.value}
                </div>
                <div style={{ fontFamily: FONT_SANS, fontSize: 14, fontWeight: 800, color: COLORS.text, marginTop: 4 }}>
                  {s.label}
                </div>
                <div style={{ fontFamily: FONT_MONO, fontSize: 11, color: COLORS.textMuted, marginTop: 3 }}>
                  {s.sub}
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Bottom CTA Hero Card */}
        <div
          style={{
            opacity: bottomIn,
            transform: `scale(${0.97 + bottomIn * 0.03})`,
            borderRadius: 18,
            background: `linear-gradient(135deg, rgba(16,185,129,0.14), rgba(34,211,238,0.12), rgba(15,23,42,0.95))`,
            border: `2px solid ${COLORS.cyan}88`,
            padding: "30px 34px",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
          }}
        >
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
              <ShieldIcon size={36} color={COLORS.cyan} />
              <span
                style={{
                  fontFamily: FONT_SANS,
                  fontSize: 38,
                  fontWeight: 900,
                  color: COLORS.text,
                  letterSpacing: "-0.03em",
                }}
              >
                AEGIS-GRAPH
              </span>
            </div>
            <div style={{ fontFamily: FONT_SANS, fontSize: 17, color: "#CBD5E1", marginTop: 6 }}>
              Rust · C · C++ (vtables) · Go · Python · TypeScript · WASI Preview 1
            </div>
            <div style={{ fontFamily: FONT_MONO, fontSize: 14, color: COLORS.cyan, marginTop: 8, fontWeight: 700 }}>
              github.com/bizzono/aegis-graph · Swappable Built-in CA / Vault / AWS KMS
            </div>
          </div>

          <div
            style={{
              textAlign: "left",
              fontFamily: FONT_MONO,
              fontSize: 13.5,
              lineHeight: 1.75,
              color: "#E2E8F0",
              backgroundColor: "#060B18",
              padding: "14px 20px",
              borderRadius: 12,
              border: `1px solid ${COLORS.borderCyan}`,
            }}
          >
            <div style={{ color: COLORS.emerald, fontWeight: 800 }}>✓ Free for Noncommercial &amp; Eval</div>
            <div style={{ color: COLORS.cyan, fontWeight: 800 }}>✓ Paid Commercial / Enterprise Licenses</div>
            <div style={{ color: COLORS.amber, fontWeight: 700 }}>✓ Debugger Trap + Live CRL Kill-Switch</div>
          </div>
        </div>
      </div>

      {/* Bottom explainer bar */}
      <div
        style={{
          position: "absolute",
          bottom: 18,
          left: 44,
          right: 44,
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          fontFamily: FONT_SANS,
          fontSize: 15,
          color: COLORS.textMuted,
          padding: "10px 18px",
          borderRadius: 10,
          backgroundColor: "rgba(15,23,42,0.88)",
          border: `1px solid ${COLORS.border}`,
        }}
      >
        <span>
          Reproduce this exact Ghidra / <code style={{ fontFamily: FONT_MONO, color: COLORS.cyan }}>wasm2c</code> test locally in 30 seconds with <code style={{ fontFamily: FONT_MONO, color: COLORS.emerald }}>./scripts/e2e_demo.sh</code>.
        </span>
        <span style={{ fontFamily: FONT_MONO, color: COLORS.cyan, fontWeight: 800, whiteSpace: "nowrap" }}>
          ZERO LOCAL SECRETS · 100% VERIFIED
        </span>
      </div>
    </div>
  );
};
