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

export const SceneDecompileBefore: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const cardIn = spring({ frame, fps, config: { damping: 16 } });
  const cmd1Opacity = interpolate(frame, [4, 16], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  const cmd2Opacity = interpolate(frame, [24, 38], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  const cmd3Opacity = interpolate(frame, [48, 62], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  const decompOpacity = interpolate(frame, [58, 80], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  const scanY = interpolate(frame, [20, 120], [0, 410], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  const stampScale = spring({
    frame: Math.max(0, frame - 122),
    fps,
    config: { damping: 12, stiffness: 190 },
  });

  return (
    <div style={{ width: "100%", height: "100%", position: "relative", overflow: "hidden" }}>
      <BackgroundGrid accent={COLORS.red} />
      <HeaderBar
        stepTag="01 · BEFORE AEGIS"
        title="Decompiling a Stripped Binary: Full Code & Secrets Exposed"
        accent={COLORS.red}
        rightBadge="vault_stripped.wasm (396 B)"
      />

      <div
        style={{
          display: "flex",
          gap: 22,
          padding: "10px 44px",
          height: 556,
          position: "relative",
          zIndex: 5,
          opacity: cardIn,
          transform: `translateY(${(1 - cardIn) * 20}px)`,
        }}
      >
        {/* Left: Real CLI Disassembly of Stripped Binary */}
        <div
          style={{
            flex: 1.02,
            borderRadius: 16,
            backgroundColor: COLORS.bgCard,
            border: `1.5px solid ${COLORS.borderRed}`,
            padding: 18,
            display: "flex",
            flexDirection: "column",
            position: "relative",
            overflow: "hidden",
            boxShadow: `0 0 36px ${COLORS.red}1C`,
          }}
        >
          {/* Red laser scanline */}
          <div
            style={{
              position: "absolute",
              left: 0,
              right: 0,
              top: 52 + scanY,
              height: 3,
              background: `linear-gradient(90deg, transparent, ${COLORS.red}, transparent)`,
              boxShadow: `0 0 18px 4px ${COLORS.red}88`,
              opacity: frame > 20 && frame < 120 ? 0.9 : 0,
              pointerEvents: "none",
            }}
          />

          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              marginBottom: 10,
            }}
          >
            <span style={{ fontFamily: FONT_MONO, fontSize: 14, fontWeight: 800, color: COLORS.text }}>
              TERMINAL · STANDARD STRIPPED BUILD
            </span>
            <span
              style={{
                fontFamily: FONT_MONO,
                fontSize: 12,
                fontWeight: 700,
                color: COLORS.amber,
                padding: "3px 9px",
                borderRadius: 6,
                backgroundColor: `${COLORS.amber}1F`,
              }}
            >
              -C strip=symbols · 4.40 b/B
            </span>
          </div>

          <div
            style={{
              flex: 1,
              backgroundColor: "#060B18",
              borderRadius: 10,
              padding: "12px 14px",
              border: `1px solid ${COLORS.border}`,
              fontFamily: FONT_MONO,
              fontSize: 12.2,
              lineHeight: 1.52,
              color: "#CBD5E1",
              overflow: "hidden",
            }}
          >
            <div style={{ opacity: cmd1Opacity }}>
              <span style={{ color: COLORS.emerald }}>$</span> rustc --target=wasm32-unknown-unknown \
              <div style={{ paddingLeft: 14 }}>
                -C opt-level=2 <span style={{ color: COLORS.amber }}>-C strip=symbols</span> lib.rs -o vault_stripped.wasm
              </div>
              <div style={{ color: COLORS.textDim, marginBottom: 6 }}>
                → WebAssembly (wasm) binary module v0x1 (396 B)
              </div>
            </div>

            <div style={{ opacity: cmd2Opacity }}>
              <span style={{ color: COLORS.emerald }}>$</span>{" "}
              <span style={{ color: COLORS.cyan }}>strings</span> vault_stripped.wasm
              <div style={{ color: "#FDA4AF", paddingLeft: 14, marginBottom: 6 }}>
                compute_batch_audit · evaluate_vault_score
              </div>
            </div>

            <div style={{ opacity: cmd3Opacity }}>
              <span style={{ color: COLORS.emerald }}>$</span>{" "}
              <span style={{ color: COLORS.cyan }}>llvm-objdump -d</span> vault_stripped.wasm
              <div style={{ color: COLORS.textDim }}>0000006e &lt;CODE&gt;:  # 6 functions in plaintext</div>
              <div>
                <span style={{ color: COLORS.textDim }}>  81:</span> local.get 1 ·{" "}
                <span style={{ color: COLORS.amber, fontWeight: 700 }}>i32.const 31</span> · i32.mul · i32.xor
              </div>
              <div>
                <span style={{ color: COLORS.textDim }}>  89:</span>{" "}
                <span style={{ color: COLORS.amber, fontWeight: 700 }}>i32.const 17</span> · i32.add ·{" "}
                <span style={{ color: COLORS.amber, fontWeight: 700 }}>i32.const 4095</span> · i32.and
              </div>
              <div>
                <span style={{ color: COLORS.textDim }}>  90:</span>{" "}
                <span style={{ color: COLORS.amber, fontWeight: 700 }}>i32.const 97</span> · i32.rem_u
              </div>
              <div>
                <span style={{ color: COLORS.textDim }}>  97:</span>{" "}
                <span style={{ color: COLORS.amber, fontWeight: 700 }}>i32.const 10000</span> · sub · mul ·{" "}
                <span style={{ color: COLORS.amber, fontWeight: 700 }}>i32.const 10000</span> · div_s
              </div>
              <div>
                <span style={{ color: COLORS.textDim }}>  a9:</span>{" "}
                <span style={{ color: COLORS.amber, fontWeight: 700 }}>i32.const 125</span> ·{" "}
                <span style={{ color: COLORS.amber, fontWeight: 700 }}>112</span> ·{" "}
                <span style={{ color: COLORS.amber, fontWeight: 700 }}>100</span> ·{" "}
                <span style={{ color: COLORS.amber, fontWeight: 700 }}>9999</span> ·{" "}
                <span style={{ color: COLORS.amber, fontWeight: 700 }}>49999</span>
              </div>
              <div style={{ marginTop: 8 }}>
                <span style={{ color: COLORS.emerald }}>$</span>{" "}
                <span style={{ color: COLORS.red, fontWeight: 700 }}>wasm2c</span> vault_stripped.wasm -o decompiled.c
              </div>
            </div>
          </div>

          <div
            style={{
              marginTop: 10,
              display: "flex",
              gap: 10,
              fontFamily: FONT_MONO,
              fontSize: 12,
              fontWeight: 700,
            }}
          >
            <div
              style={{
                flex: 1,
                padding: "7px 10px",
                borderRadius: 8,
                backgroundColor: `${COLORS.red}1A`,
                color: COLORS.red,
                textAlign: "center",
              }}
            >
              6 / 6 Functions Plaintext
            </div>
            <div
              style={{
                flex: 1,
                padding: "7px 10px",
                borderRadius: 8,
                backgroundColor: `${COLORS.amber}1A`,
                color: COLORS.amber,
                textAlign: "center",
              }}
            >
              Magic Header: 00 61 73 6d (\0asm)
            </div>
          </div>
        </div>

        {/* Right: Verbatim Decompiler Output (wasm2c / Ghidra) */}
        <div
          style={{
            flex: 1.05,
            borderRadius: 16,
            backgroundColor: COLORS.bgCard,
            border: `1.5px solid ${COLORS.borderRed}`,
            padding: 18,
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
            boxShadow: `0 0 36px ${COLORS.red}1C`,
          }}
        >
          <div>
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                marginBottom: 10,
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <AlertIcon size={18} color={COLORS.red} />
                <span style={{ fontFamily: FONT_MONO, fontSize: 14, fontWeight: 800, color: "#FDA4AF" }}>
                  DECOMPILER OUTPUT (wasm2c / Ghidra)
                </span>
              </div>
              <span
                style={{
                  fontFamily: FONT_MONO,
                  fontSize: 11.5,
                  color: COLORS.red,
                  fontWeight: 800,
                  padding: "3px 8px",
                  borderRadius: 6,
                  backgroundColor: `${COLORS.red}20`,
                }}
              >
                OFFLINE · 0.02s
              </span>
            </div>

            <div
              style={{
                opacity: decompOpacity,
                backgroundColor: "#060B18",
                borderRadius: 10,
                padding: "13px 15px",
                border: `1px solid ${COLORS.border}`,
                fontFamily: FONT_MONO,
                fontSize: 12.6,
                lineHeight: 1.56,
                color: "#E2E8F0",
              }}
            >
              <div style={{ color: "#94A3B8" }}>
                {"/* func[1] — secret mix_integrity_tag() STOLEN */"}
              </div>
              <div>
                <span style={{ color: COLORS.cyan }}>u32</span> w2c_vault_f1(u32 var_p0, u32 var_p1) {"{"}
              </div>
              <div style={{ paddingLeft: 14 }}>
                var_i0 = (var_p1 * <span style={{ color: COLORS.amber, fontWeight: 800 }}>31u</span>) ^ var_p0;
              </div>
              <div style={{ paddingLeft: 14 }}>
                var_i0 = (var_i0 + <span style={{ color: COLORS.amber, fontWeight: 800 }}>17u</span>) &amp;{" "}
                <span style={{ color: COLORS.amber, fontWeight: 800 }}>4095u</span>;
              </div>
              <div style={{ paddingLeft: 14 }}>
                <span style={{ color: COLORS.violet }}>return</span> REM_U(var_i0,{" "}
                <span style={{ color: COLORS.amber, fontWeight: 800 }}>97u</span>);
              </div>
              <div>{"}"}</div>

              <div style={{ color: "#94A3B8", marginTop: 8 }}>
                {"/* func[2] — secret apply_risk_haircut() STOLEN */"}
              </div>
              <div>
                <span style={{ color: COLORS.cyan }}>u32</span> w2c_vault_f2(u32 var_p0, u32 var_p1) {"{"}
              </div>
              <div style={{ paddingLeft: 14 }}>
                var_i0 = (<span style={{ color: COLORS.amber, fontWeight: 800 }}>10000u</span> - var_p1) * var_p0;
              </div>
              <div style={{ paddingLeft: 14 }}>
                <span style={{ color: COLORS.violet }}>return</span> I32_DIV_S(var_i0,{" "}
                <span style={{ color: COLORS.amber, fontWeight: 800 }}>10000u</span>);
              </div>
              <div>{"}"}</div>

              <div style={{ color: "#94A3B8", marginTop: 8 }}>
                {"/* func[3] — secret pricing tiers STOLEN */"}
              </div>
              <div>
                <span style={{ color: COLORS.cyan }}>u32</span> w2c_vault_f3(u32 p0) {"{"}{" "}
                <span style={{ color: COLORS.violet }}>return</span> p0 &gt;{" "}
                <span style={{ color: COLORS.amber, fontWeight: 800 }}>49999</span> ?{" "}
                <span style={{ color: COLORS.amber, fontWeight: 800 }}>125</span> : p0 &gt;{" "}
                <span style={{ color: COLORS.amber, fontWeight: 800 }}>9999</span> ?{" "}
                <span style={{ color: COLORS.amber, fontWeight: 800 }}>112</span> : 100; {"}"}
              </div>
            </div>
          </div>

          <div
            style={{
              transform: `scale(${stampScale})`,
              opacity: stampScale,
              backgroundColor: `${COLORS.red}28`,
              border: `2px solid ${COLORS.red}`,
              borderRadius: 10,
              padding: "11px 16px",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              fontFamily: FONT_MONO,
              fontSize: 13.5,
              fontWeight: 800,
              color: "#FFE4E6",
              boxShadow: `0 0 24px ${COLORS.red}44`,
            }}
          >
            <span>RESULT: 100% SOURCE LOGIC RECOVERED</span>
            <span style={{ color: COLORS.red }}>IP STOLEN</span>
          </div>
        </div>
      </div>

      {/* Bottom explainer */}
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
          backgroundColor: "rgba(15,23,42,0.85)",
          border: `1px solid ${COLORS.border}`,
        }}
      >
        <span>
          Stripping symbols never hides plaintext opcodes — <strong style={{ color: COLORS.text }}>wasm2c, llvm-objdump &amp; Ghidra</strong> recover your exact formulas offline.
        </span>
        <span style={{ fontFamily: FONT_MONO, color: COLORS.red, fontWeight: 800, whiteSpace: "nowrap" }}>
          0 KEYS NEEDED
        </span>
      </div>
    </div>
  );
};
