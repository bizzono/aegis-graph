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
} from "../theme";

export const SceneShatter: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const layer1In = spring({ frame: Math.max(0, frame - 8), fps, config: { damping: 15 } });
  const layer2In = spring({ frame: Math.max(0, frame - 22), fps, config: { damping: 15 } });
  const layer3In = spring({ frame: Math.max(0, frame - 36), fps, config: { damping: 15 } });
  const cjFly = spring({ frame: Math.max(0, frame - 52), fps, config: { damping: 14 } });

  const entropy = interpolate(frame, [10, 90], [4.402, 7.98], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  const layers = [
    {
      name: "LAYER 1 · ENCRYPTED FUNCTION BODIES",
      detail: "AES-256-GCM · Unique Ephemeral DEK per Function · Shuffled Opaque IDs",
      accent: COLORS.cyan,
      prog: layer1In,
      badge: "4 Client-Leased + 2 Enclave Stubs",
    },
    {
      name: "LAYER 2 · CALL-GRAPH & VTABLE EDGES",
      detail: "Direct calls + call_indirect slots shattered into keyed tbl_<sha256> tokens",
      accent: COLORS.violet,
      prog: layer2In,
      badge: "13 Direct + 4 Indirect Edges",
    },
    {
      name: "LAYER 3 · TYPE & STACK SIGNATURES",
      detail: "Param/Result/Local types & export manifest encrypted + DEKs zeroized in RAM",
      accent: COLORS.emerald,
      prog: layer3In,
      badge: "0 Plaintext Symbols",
    },
  ];

  return (
    <div style={{ width: "100%", height: "100%", position: "relative", overflow: "hidden" }}>
      <BackgroundGrid accent={COLORS.cyan} />
      <HeaderBar
        stepTag="02 · AEGIS PROTECT"
        title="3-Layer Cryptographic Shattering + Crown-Jewel Enclave Stripping"
        accent={COLORS.cyan}
        rightBadge="aegis protect --auto-crown-jewels 2"
      />

      <div
        style={{
          display: "flex",
          gap: 28,
          padding: "16px 44px",
          position: "relative",
          zIndex: 5,
        }}
      >
        {/* Left: 3 Encrypted Layers inside Client .aegis */}
        <div style={{ flex: 1.25, display: "flex", flexDirection: "column", gap: 16 }}>
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              padding: "10px 16px",
              borderRadius: 10,
              backgroundColor: COLORS.bgCard,
              border: `1px solid ${COLORS.borderCyan}`,
            }}
          >
            <span style={{ fontFamily: FONT_MONO, fontSize: 14.5, fontWeight: 700, color: COLORS.text, whiteSpace: "nowrap" }}>
              Client Artifact: app.aegis (Untrusted Host)
            </span>
            <span
              style={{
                fontFamily: FONT_MONO,
                fontSize: 14,
                fontWeight: 800,
                color: COLORS.emerald,
                whiteSpace: "nowrap",
              }}
            >
              Entropy: {entropy.toFixed(2)} b/B
            </span>
          </div>

          {layers.map((l) => (
            <div
              key={l.name}
              style={{
                opacity: l.prog,
                transform: `translateX(${(1 - l.prog) * -32}px)`,
                padding: "18px 20px",
                borderRadius: 14,
                backgroundColor: COLORS.bgCard,
                border: `1.5px solid ${l.accent}77`,
                boxShadow: `0 0 24px ${l.accent}18`,
              }}
            >
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  marginBottom: 8,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <LockIcon size={18} color={l.accent} />
                  <span
                    style={{
                      fontFamily: FONT_MONO,
                      fontSize: 14.5,
                      fontWeight: 800,
                      color: l.accent,
                    }}
                  >
                    {l.name}
                  </span>
                </div>
                <span
                  style={{
                    fontFamily: FONT_MONO,
                    fontSize: 12,
                    color: COLORS.text,
                    backgroundColor: `${l.accent}22`,
                    padding: "4px 10px",
                    borderRadius: 6,
                  }}
                >
                  {l.badge}
                </span>
              </div>
              <div style={{ fontFamily: FONT_SANS, fontSize: 14.5, color: COLORS.textMuted }}>
                {l.detail}
              </div>
            </div>
          ))}

          {/* Envelope wrap proof */}
          <div
            style={{
              padding: "12px 18px",
              borderRadius: 12,
              backgroundColor: `${COLORS.emerald}14`,
              border: `1px solid ${COLORS.borderGreen}`,
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              gap: 12,
              fontFamily: FONT_MONO,
              fontSize: 12.5,
              color: "#A7F3D0",
            }}
          >
            <span style={{ whiteSpace: "nowrap" }}>DEKs Wrapped Under CA Key (ECIES P-256 / Vault / KMS)</span>
            <span style={{ fontWeight: 800, color: COLORS.emerald, whiteSpace: "nowrap" }}>ZERO LOCAL KEYS</span>
          </div>
        </div>

        {/* Right: Crown-Jewel Enclave Vault (Physically Stripped from Client!) */}
        <div
          style={{
            flex: 0.9,
            borderRadius: 16,
            backgroundColor: COLORS.bgCard,
            border: `2px solid ${COLORS.amber}`,
            padding: 24,
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
            boxShadow: `0 0 40px ${COLORS.amber}25`,
            opacity: cjFly,
            transform: `translateX(${(1 - cjFly) * 40}px)`,
          }}
        >
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 10 }}>
              <CrownIcon size={26} color={COLORS.amber} />
              <span
                style={{
                  fontFamily: FONT_SANS,
                  fontSize: 20,
                  fontWeight: 800,
                  color: COLORS.amber,
                }}
              >
                CA CROWN-JEWEL VAULT
              </span>
            </div>
            <div
              style={{
                fontFamily: FONT_SANS,
                fontSize: 14.5,
                color: COLORS.textMuted,
                lineHeight: 1.5,
                marginBottom: 18,
              }}
            >
              Highest-IP core functions are{" "}
              <strong style={{ color: COLORS.text }}>physically stripped</strong> from{" "}
              <code style={{ fontFamily: FONT_MONO, color: COLORS.cyan }}>app.aegis</code> and
              never leave your CA Enclave server.
            </div>

            {[
              { fn: "fn_7bcf... (mix_integrity_tag)", tag: "ENCLAVE_ONLY · 0B ON CLIENT" },
              { fn: "fn_a34e... (apply_risk_haircut)", tag: "ENCLAVE_ONLY · 0B ON CLIENT" },
            ].map((item, idx) => (
              <div
                key={item.fn}
                style={{
                  padding: "14px 16px",
                  borderRadius: 10,
                  backgroundColor: "#060B18",
                  border: `1px solid ${COLORS.amber}66`,
                  marginBottom: 12,
                  transform: `translateY(${(1 - cjFly) * (16 + idx * 10)}px)`,
                }}
              >
                <div style={{ fontFamily: FONT_MONO, fontSize: 13.5, color: COLORS.text, fontWeight: 700 }}>
                  {item.fn}
                </div>
                <div style={{ fontFamily: FONT_MONO, fontSize: 12, color: COLORS.amber, marginTop: 4 }}>
                  {item.tag}
                </div>
              </div>
            ))}
          </div>

          <div
            style={{
              padding: "12px 14px",
              borderRadius: 10,
              backgroundColor: `${COLORS.amber}1A`,
              border: `1px solid ${COLORS.amber}88`,
              fontFamily: FONT_MONO,
              fontSize: 12.5,
              color: "#FEF3C7",
            }}
          >
            Client sees only:{" "}
            <span style={{ color: COLORS.amber }}>
              {"{ ciphertext: null, wrapped_dek: null }"}
            </span>
          </div>
        </div>
      </div>

      {/* Bottom Entropy Bar */}
      <div
        style={{
          position: "absolute",
          bottom: 24,
          left: 44,
          right: 44,
          padding: "12px 20px",
          borderRadius: 12,
          backgroundColor: "rgba(15,23,42,0.85)",
          border: `1px solid ${COLORS.border}`,
          display: "flex",
          alignItems: "center",
          gap: 20,
        }}
      >
        <span style={{ fontFamily: FONT_MONO, fontSize: 13.5, color: COLORS.textMuted, whiteSpace: "nowrap" }}>
          SHANNON ENTROPY:
        </span>
        <div
          style={{
            flex: 1,
            height: 12,
            borderRadius: 999,
            backgroundColor: "#1E293B",
            overflow: "hidden",
          }}
        >
          <div
            style={{
              width: `${(entropy / 8.0) * 100}%`,
              height: "100%",
              background: `linear-gradient(90deg, ${COLORS.red}, ${COLORS.amber}, ${COLORS.emerald})`,
            }}
          />
        </div>
        <span style={{ fontFamily: FONT_MONO, fontSize: 14, fontWeight: 800, color: COLORS.emerald }}>
          {entropy.toFixed(2)} / 8.00 bits/byte
        </span>
      </div>
    </div>
  );
};
