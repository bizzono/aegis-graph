import React from "react";
import { interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import {
  AlertIcon,
  BackgroundGrid,
  COLORS,
  FONT_MONO,
  FONT_SANS,
  HeaderBar,
} from "../theme";

const LEAKED_RUST_LINES = [
  "// AI Decompiler Output (Offline · 0s CA contact)",
  "pub fn evaluate_vault_score(amt: i32, bps: i32) -> i32 {",
  "  let mult = if amt >= 50000 { 125 }",
  "             else if amt >= 10000 { 112 } else { 100 };",
  "  let net  = ((amt * mult / 100) * (10000 - bps)) / 10000;",
  "  let tag  = (((net ^ (bps * 31)) + 17) & 0x0FFF) % 97;",
  "  net + tag  // SECRET FORMULA RECOVERED!",
  "}",
];

export const SceneThreat: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const cardIn = spring({ frame, fps, config: { damping: 16 } });
  const scanY = interpolate(frame, [10, 95], [0, 340], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const totalChars = LEAKED_RUST_LINES.join("\n").length;
  const typedChars = Math.floor(
    interpolate(frame, [20, 105], [0, totalChars], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
    })
  );
  const alertScale = spring({
    frame: Math.max(0, frame - 92),
    fps,
    config: { damping: 12, stiffness: 180 },
  });

  const fullText = LEAKED_RUST_LINES.join("\n").slice(0, typedChars);

  return (
    <div style={{ width: "100%", height: "100%", position: "relative", overflow: "hidden" }}>
      <BackgroundGrid accent={COLORS.red} />
      <HeaderBar
        stepTag="01 · WITHOUT AEGIS"
        title='Why Traditional Binaries Fail Against AI ("Save Now, Decompile Later")'
        accent={COLORS.red}
        rightBadge="rustc -C strip=symbols"
      />

      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          padding: "18px 44px",
          gap: 24,
          position: "relative",
          zIndex: 5,
          opacity: cardIn,
          transform: `translateY(${(1 - cardIn) * 24}px)`,
        }}
      >
        {/* Left: Stripped Binary */}
        <div
          style={{
            width: 390,
            height: 410,
            borderRadius: 16,
            backgroundColor: COLORS.bgCard,
            border: `1.5px solid ${COLORS.borderRed}`,
            padding: 22,
            position: "relative",
            overflow: "hidden",
            boxShadow: `0 0 36px ${COLORS.red}20`,
          }}
        >
          {/* Red laser scanline */}
          <div
            style={{
              position: "absolute",
              left: 0,
              right: 0,
              top: 56 + scanY,
              height: 4,
              background: `linear-gradient(90deg, transparent, ${COLORS.red}, transparent)`,
              boxShadow: `0 0 20px 6px ${COLORS.red}88`,
              opacity: frame > 8 && frame < 105 ? 1 : 0,
            }}
          />

          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              marginBottom: 14,
            }}
          >
            <span
              style={{
                fontFamily: FONT_MONO,
                fontSize: 16,
                fontWeight: 700,
                color: COLORS.text,
              }}
            >
              vault_stripped.wasm
            </span>
            <span
              style={{
                fontFamily: FONT_MONO,
                fontSize: 13,
                color: COLORS.amber,
                padding: "3px 9px",
                borderRadius: 6,
                backgroundColor: `${COLORS.amber}1F`,
              }}
            >
              Entropy: 4.402 b/B
            </span>
          </div>

          <div
            style={{
              fontFamily: FONT_MONO,
              fontSize: 13.5,
              lineHeight: 1.65,
              color: "#CBD5E1",
              backgroundColor: "#060B18",
              borderRadius: 10,
              padding: 14,
              border: `1px solid ${COLORS.border}`,
            }}
          >
            <div>
              <span style={{ color: COLORS.textDim }}>0000:</span>{" "}
              <span style={{ color: COLORS.red }}>00 61 73 6d</span> 01 00 00 00{" "}
              <span style={{ color: COLORS.textDim }}>; \0asm</span>
            </div>
            <div>
              <span style={{ color: COLORS.textDim }}>func 0:</span> local.get 0 ·{" "}
              <span style={{ color: COLORS.amber, fontWeight: 700 }}>i32.const 50000</span>
            </div>
            <div>
              <span style={{ color: COLORS.textDim }}>func 1:</span>{" "}
              <span style={{ color: COLORS.amber, fontWeight: 700 }}>i32.const 10000</span> · i32.sub
            </div>
            <div>
              <span style={{ color: COLORS.textDim }}>func 2:</span>{" "}
              <span style={{ color: COLORS.amber, fontWeight: 700 }}>i32.const 112</span> ·{" "}
              <span style={{ color: COLORS.amber, fontWeight: 700 }}>i32.const 125</span>
            </div>
            <div>
              <span style={{ color: COLORS.textDim }}>func 3:</span> i32.xor ·{" "}
              <span style={{ color: COLORS.amber, fontWeight: 700 }}>i32.const 97</span> · i32.rem_s
            </div>
            <div>
              <span style={{ color: COLORS.textDim }}>export:</span>{" "}
              <span style={{ color: COLORS.red }}>"evaluate_vault_score"</span>
            </div>
            <div>
              <span style={{ color: COLORS.textDim }}>graph:</span> call $0 → call $1 → call $2 → call $3
            </div>
          </div>

          <div
            style={{
              marginTop: 14,
              display: "flex",
              gap: 10,
              fontFamily: FONT_MONO,
              fontSize: 12.5,
            }}
          >
            <div
              style={{
                flex: 1,
                padding: "8px 10px",
                borderRadius: 8,
                backgroundColor: `${COLORS.red}1A`,
                color: COLORS.red,
                textAlign: "center",
                fontWeight: 700,
              }}
            >
              6/6 Fns Plaintext
            </div>
            <div
              style={{
                flex: 1,
                padding: "8px 10px",
                borderRadius: 8,
                backgroundColor: `${COLORS.amber}1A`,
                color: COLORS.amber,
                textAlign: "center",
                fontWeight: 700,
              }}
            >
              80% Constants Leaked
            </div>
          </div>
        </div>

        {/* Center Arrow -> AI Decompiler */}
        <div
          style={{
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            gap: 10,
            width: 175,
          }}
        >
          <div
            style={{
              padding: "14px 16px",
              borderRadius: 14,
              backgroundColor: `${COLORS.red}20`,
              border: `2px solid ${COLORS.red}`,
              textAlign: "center",
              boxShadow: `0 0 28px ${COLORS.red}44`,
            }}
          >
            <div style={{ display: "flex", justifyContent: "center", marginBottom: 6 }}>
              <AlertIcon size={28} color={COLORS.red} />
            </div>
            <div
              style={{
                fontFamily: FONT_SANS,
                fontSize: 15,
                fontWeight: 800,
                color: COLORS.text,
              }}
            >
              AI DECOMPILER
            </div>
            <div style={{ fontFamily: FONT_MONO, fontSize: 11.5, color: "#FDA4AF" }}>
              LLM + Ghidra Offline
            </div>
          </div>
          <svg width="150" height="24" viewBox="0 0 150 24">
            <line
              x1="6"
              y1="12"
              x2="132"
              y2="12"
              stroke={COLORS.red}
              strokeWidth="3"
              strokeDasharray="8 6"
              strokeDashoffset={-frame * 2.5}
            />
            <polygon points="130,5 146,12 130,19" fill={COLORS.red} />
          </svg>
        </div>

        {/* Right: Stolen Source Code */}
        <div
          style={{
            flex: 1,
            height: 410,
            borderRadius: 16,
            backgroundColor: COLORS.bgCard,
            border: `1.5px solid ${COLORS.borderRed}`,
            padding: 22,
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
          }}
        >
          <div>
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                marginBottom: 12,
              }}
            >
              <span
                style={{
                  fontFamily: FONT_MONO,
                  fontSize: 15,
                  fontWeight: 700,
                  color: "#FDA4AF",
                }}
              >
                recovered_stolen_ip.rs
              </span>
              <span
                style={{
                  fontFamily: FONT_MONO,
                  fontSize: 12.5,
                  color: COLORS.red,
                  fontWeight: 700,
                }}
              >
                OFFLINE · UNDETECTED
              </span>
            </div>
            <pre
              style={{
                margin: 0,
                fontFamily: FONT_MONO,
                fontSize: 13.5,
                lineHeight: 1.65,
                color: "#E2E8F0",
                backgroundColor: "#060B18",
                padding: 16,
                borderRadius: 10,
                border: `1px solid ${COLORS.border}`,
                minHeight: 240,
                whiteSpace: "pre-wrap",
              }}
            >
              {fullText}
              <span style={{ color: COLORS.red }}>▋</span>
            </pre>
          </div>

          <div
            style={{
              transform: `scale(${alertScale})`,
              opacity: alertScale,
              backgroundColor: `${COLORS.red}28`,
              border: `1.5px solid ${COLORS.red}`,
              borderRadius: 10,
              padding: "10px 14px",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              fontFamily: FONT_MONO,
              fontSize: 13.5,
              fontWeight: 800,
              color: "#FFE4E6",
            }}
          >
            <span>COMPROMISE: 100% LOGIC & IP EXTRACTED</span>
            <span style={{ color: COLORS.red }}>DEFENSE FAILED</span>
          </div>
        </div>
      </div>

      {/* Bottom explainer */}
      <div
        style={{
          position: "absolute",
          bottom: 24,
          left: 44,
          right: 44,
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          fontFamily: FONT_SANS,
          fontSize: 16,
          color: COLORS.textMuted,
          padding: "12px 20px",
          borderRadius: 12,
          backgroundColor: "rgba(15,23,42,0.8)",
          border: `1px solid ${COLORS.border}`,
        }}
      >
        <span>
          Stripping symbols and obfuscating control flow cannot stop frontier LLMs from reading
          plaintext opcodes &amp; constants offline.
        </span>
        <span style={{ fontFamily: FONT_MONO, color: COLORS.red, fontWeight: 700 }}>
          0 KEYS NEEDED BY ATTACKER
        </span>
      </div>
    </div>
  );
};
