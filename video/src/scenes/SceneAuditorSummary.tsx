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

export const SceneAuditorSummary: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const cardIn = spring({ frame, fps, config: { damping: 14 } });

  const stats = [
    { label: "Offline AI Recovery", value: "0.0%", sub: "7.98 b/B Entropy", color: COLORS.emerald },
    { label: "Root RAM Crown Jewels", value: "0 Bytes", sub: "CA Remote Enclave", color: COLORS.amber },
    { label: "Cross-Lease Overlap", value: "0.0%", sub: "Polymorphic JIT", color: COLORS.cyan },
    { label: "Authorized Auditor", value: "100%", sub: "GNN=1.00 · Verified", color: COLORS.violet },
  ];

  return (
    <div style={{ width: "100%", height: "100%", position: "relative", overflow: "hidden" }}>
      <BackgroundGrid accent={COLORS.emerald} />
      <HeaderBar
        stepTag="05 · AUTHORIZED AUDIT + SUMMARY"
        title="Asymmetric Security: 0% for Attackers · 100% for Authorized Auditors"
        accent={COLORS.emerald}
        rightBadge="role=auditor · PyTorch GNN"
      />

      <div
        style={{
          padding: "24px 44px",
          display: "flex",
          flexDirection: "column",
          gap: 24,
          opacity: cardIn,
          transform: `scale(${0.96 + cardIn * 0.04})`,
          position: "relative",
          zIndex: 5,
        }}
      >
        {/* 4 Metric Cards */}
        <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 18 }}>
          {stats.map((s) => (
            <div
              key={s.label}
              style={{
                borderRadius: 16,
                backgroundColor: COLORS.bgCard,
                border: `1.5px solid ${s.color}77`,
                padding: "22px 18px",
                textAlign: "center",
                boxShadow: `0 0 28px ${s.color}1C`,
              }}
            >
              <div
                style={{
                  fontFamily: FONT_MONO,
                  fontSize: 38,
                  fontWeight: 900,
                  color: s.color,
                  letterSpacing: "-0.02em",
                }}
              >
                {s.value}
              </div>
              <div
                style={{
                  fontFamily: FONT_SANS,
                  fontSize: 16,
                  fontWeight: 700,
                  color: COLORS.text,
                  marginTop: 8,
                }}
              >
                {s.label}
              </div>
              <div
                style={{
                  fontFamily: FONT_MONO,
                  fontSize: 12.5,
                  color: COLORS.textMuted,
                  marginTop: 4,
                }}
              >
                {s.sub}
              </div>
            </div>
          ))}
        </div>

        {/* Hero Closing Banner */}
        <div
          style={{
            borderRadius: 20,
            background: `linear-gradient(135deg, rgba(16,185,129,0.14), rgba(34,211,238,0.12), rgba(15,23,42,0.95))`,
            border: `2px solid ${COLORS.cyan}88`,
            padding: "32px 36px",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
          }}
        >
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
              <ShieldIcon size={40} color={COLORS.cyan} />
              <span
                style={{
                  fontFamily: FONT_SANS,
                  fontSize: 44,
                  fontWeight: 900,
                  color: COLORS.text,
                  letterSpacing: "-0.03em",
                }}
              >
                AEGIS-GRAPH
              </span>
            </div>
            <div
              style={{
                fontFamily: FONT_SANS,
                fontSize: 19,
                color: "#CBD5E1",
                marginTop: 10,
              }}
            >
              Universal WebAssembly Protection &amp; CA-Gated AI Forensic Reconstruction
            </div>
            <div
              style={{
                fontFamily: FONT_MONO,
                fontSize: 15,
                color: COLORS.cyan,
                marginTop: 12,
                fontWeight: 700,
              }}
            >
              github.com/bizzono/aegis-graph · Swappable Built-in CA / Vault / AWS KMS
            </div>
          </div>

          <div
            style={{
              textAlign: "right",
              fontFamily: FONT_MONO,
              fontSize: 14,
              lineHeight: 1.8,
              color: "#E2E8F0",
              backgroundColor: "#060B18",
              padding: "16px 22px",
              borderRadius: 12,
              border: `1px solid ${COLORS.borderCyan}`,
            }}
          >
            <div style={{ color: COLORS.emerald, fontWeight: 800 }}>✓ Noncommercial: Free</div>
            <div style={{ color: COLORS.cyan, fontWeight: 800 }}>✓ Pro / Enterprise Licenses</div>
            <div style={{ color: COLORS.amber, fontWeight: 700 }}>✓ Live CRL Kill-Switch</div>
          </div>
        </div>
      </div>
    </div>
  );
};
