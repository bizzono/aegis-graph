import React from "react";
import { interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import {
  BackgroundGrid,
  COLORS,
  FONT_MONO,
  FONT_SANS,
  HeaderBar,
  ShieldIcon,
} from "../theme";

interface ToolFail {
  cmd: string;
  out: string;
  badge: string;
  startFrame: number;
}

const TOOL_FAILS: ToolFail[] = [
  {
    cmd: "$ wasm2c rust_vault.aegis -o fail.c",
    out: "0000004: error: bad magic value",
    badge: "DECOMPILE FAILED",
    startFrame: 8,
  },
  {
    cmd: "$ llvm-objdump -d rust_vault.aegis",
    out: "error: 'rust_vault.aegis': invalid tapi_tbd_version section",
    badge: "DISASM FAILED",
    startFrame: 32,
  },
  {
    cmd: "$ strings rust_vault.aegis | grep evaluate_vault_score",
    out: "(0 matches — 0 symbols & 0 secret constants in file)",
    badge: "0 LEAKS",
    startFrame: 56,
  },
  {
    cmd: "$ aegis recover --bundle rust_vault.aegis --offline",
    out: "AEGIS_DENIED_OFFLINE: bundle contains ZERO local keys",
    badge: "CRYPTO DENIED",
    startFrame: 80,
  },
];

export const SceneGhidraBlocked: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const ghidraIn = spring({ frame: Math.max(0, frame - 24), fps, config: { damping: 16 } });
  const stampScale = spring({
    frame: Math.max(0, frame - 122),
    fps,
    config: { damping: 12, stiffness: 190 },
  });

  return (
    <div style={{ width: "100%", height: "100%", position: "relative", overflow: "hidden" }}>
      <BackgroundGrid accent={COLORS.emerald} />
      <HeaderBar
        stepTag="03 · AFTER AEGIS"
        title="Same Library Loaded Into Ghidra, wasm2c & llvm-objdump — Blocked"
        accent={COLORS.emerald}
        rightBadge="0 FUNCTIONS · 0 BYTES LEAKED"
      />

      <div
        style={{
          display: "flex",
          gap: 22,
          padding: "10px 44px",
          height: 556,
          position: "relative",
          zIndex: 5,
        }}
      >
        {/* Left: Real verbatim CLI tool failures */}
        <div
          style={{
            flex: 0.96,
            borderRadius: 16,
            backgroundColor: COLORS.bgCard,
            border: `1.5px solid ${COLORS.borderGreen}`,
            padding: 16,
            display: "flex",
            flexDirection: "column",
            gap: 11,
            boxShadow: `0 0 32px ${COLORS.emerald}18`,
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <span style={{ fontFamily: FONT_MONO, fontSize: 13.5, fontWeight: 800, color: COLORS.emerald }}>
              REAL CLI DECOMPILERS ON rust_vault.aegis
            </span>
            <span
              style={{
                fontFamily: FONT_MONO,
                fontSize: 11,
                color: COLORS.textMuted,
                padding: "2px 8px",
                borderRadius: 6,
                backgroundColor: "rgba(15,23,42,0.9)",
                border: `1px solid ${COLORS.border}`,
              }}
            >
              VERBATIM OUTPUT
            </span>
          </div>

          {TOOL_FAILS.map((t) => {
            const prog = interpolate(frame, [t.startFrame, t.startFrame + 14], [0, 1], {
              extrapolateLeft: "clamp",
              extrapolateRight: "clamp",
            });
            return (
              <div
                key={t.cmd}
                style={{
                  opacity: prog,
                  transform: `translateY(${(1 - prog) * 10}px)`,
                  backgroundColor: "#060B18",
                  borderRadius: 10,
                  padding: "10px 12px",
                  border: `1px solid ${COLORS.borderGreen}`,
                  fontFamily: FONT_MONO,
                }}
              >
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 8,
                    marginBottom: 4,
                  }}
                >
                  <span style={{ fontSize: 11.8, color: "#E2E8F0", fontWeight: 700 }}>{t.cmd}</span>
                  <span
                    style={{
                      fontSize: 10.5,
                      fontWeight: 800,
                      color: COLORS.emerald,
                      backgroundColor: `${COLORS.emerald}22`,
                      padding: "2px 7px",
                      borderRadius: 5,
                      whiteSpace: "nowrap",
                    }}
                  >
                    {t.badge}
                  </span>
                </div>
                <div style={{ fontSize: 11.6, color: "#FDA4AF" }}>{t.out}</div>
              </div>
            );
          })}
        </div>

        {/* Right: Ghidra CodeBrowser / Decompiler View on rust_vault.aegis */}
        <div
          style={{
            flex: 1.12,
            borderRadius: 16,
            backgroundColor: "#090F1E",
            border: `1.5px solid ${COLORS.borderCyan}`,
            display: "flex",
            flexDirection: "column",
            overflow: "hidden",
            opacity: ghidraIn,
            transform: `translateX(${(1 - ghidraIn) * 24}px)`,
            boxShadow: `0 0 36px ${COLORS.cyan}1A`,
          }}
        >
          {/* Ghidra Window Titlebar */}
          <div
            style={{
              backgroundColor: "#111A2E",
              padding: "9px 14px",
              borderBottom: `1px solid ${COLORS.border}`,
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              fontFamily: FONT_MONO,
              fontSize: 12,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <span style={{ width: 9, height: 9, borderRadius: 99, backgroundColor: COLORS.red, display: "inline-block" }} />
              <span style={{ width: 9, height: 9, borderRadius: 99, backgroundColor: COLORS.amber, display: "inline-block" }} />
              <span style={{ width: 9, height: 9, borderRadius: 99, backgroundColor: COLORS.emerald, display: "inline-block" }} />
              <span style={{ color: COLORS.text, fontWeight: 800, marginLeft: 4, whiteSpace: "nowrap" }}>
                Ghidra CodeBrowser — rust_vault.aegis [Raw]
              </span>
            </div>
            <span style={{ color: COLORS.red, fontWeight: 800, whiteSpace: "nowrap" }}>No \0asm Header</span>
          </div>

          {/* Ghidra 2-pane body */}
          <div style={{ flex: 1, display: "flex", minHeight: 0 }}>
            {/* Ghidra Symbol Tree */}
            <div
              style={{
                width: 170,
                borderRight: `1px solid ${COLORS.border}`,
                padding: 12,
                backgroundColor: "#070C18",
                fontFamily: FONT_MONO,
                fontSize: 11.8,
                lineHeight: 1.85,
                color: COLORS.textMuted,
              }}
            >
              <div style={{ color: COLORS.cyan, fontWeight: 800, marginBottom: 6, fontSize: 11 }}>
                SYMBOL TREE
              </div>
              <div>▸ Imports <span style={{ color: COLORS.emerald }}>(0)</span></div>
              <div>▸ Exports <span style={{ color: COLORS.emerald }}>(0)</span></div>
              <div>▸ Functions <span style={{ color: COLORS.emerald }}>(0)</span></div>
              <div>▸ Labels <span style={{ color: COLORS.emerald }}>(0)</span></div>
              <div>▸ Classes <span style={{ color: COLORS.emerald }}>(0)</span></div>
              <div
                style={{
                  marginTop: 14,
                  padding: "8px 8px",
                  borderRadius: 6,
                  backgroundColor: `${COLORS.amber}16`,
                  border: `1px solid ${COLORS.amber}55`,
                  fontSize: 10.8,
                  lineHeight: 1.45,
                  color: "#FEF3C7",
                }}
              >
                Auto-Analysis:<br />
                <strong style={{ color: COLORS.amber }}>0 instructions</strong><br />
                disassembled
              </div>
            </div>

            {/* Ghidra Listing + Decompiler Stack */}
            <div style={{ flex: 1, display: "flex", flexDirection: "column", padding: 12, gap: 10 }}>
              {/* Listing Pane */}
              <div
                style={{
                  backgroundColor: "#050914",
                  borderRadius: 8,
                  border: `1px solid ${COLORS.border}`,
                  padding: "10px 12px",
                  fontFamily: FONT_MONO,
                  fontSize: 11.4,
                  lineHeight: 1.52,
                  color: "#94A3B8",
                }}
              >
                <div style={{ color: COLORS.cyan, fontWeight: 800, marginBottom: 4, fontSize: 11, whiteSpace: "nowrap" }}>
                  LISTING · RAW BYTES (7.98 b/B · NOT CODE)
                </div>
                <div>
                  <span style={{ color: COLORS.textDim }}>00000000</span> 7b 0a 20 20 22 66 6f  {"{\"format_version\":\"aegis-graph/v1\""}
                </div>
                <div>
                  <span style={{ color: COLORS.textDim }}>00000180</span> 4f 36 5a 68 6d 72 41  <span style={{ color: COLORS.amber }}>O6ZhmrAmS9pHeqkTYiwS6xaz...</span>
                </div>
                <div>
                  <span style={{ color: COLORS.textDim }}>000004a0</span> 65 6e 63 6c 61 76 65  <span style={{ color: COLORS.emerald }}>&quot;enclave_only&quot; (0B payload)</span>
                </div>
              </div>

              {/* Decompiler Pane */}
              <div
                style={{
                  flex: 1,
                  backgroundColor: "#050914",
                  borderRadius: 8,
                  border: `1px solid ${COLORS.borderGreen}`,
                  padding: "11px 13px",
                  fontFamily: FONT_MONO,
                  fontSize: 12,
                  lineHeight: 1.58,
                  color: "#CBD5E1",
                  display: "flex",
                  flexDirection: "column",
                  justifyContent: "space-between",
                }}
              >
                <div>
                  <div style={{ color: COLORS.emerald, fontWeight: 800, marginBottom: 6, fontSize: 11 }}>
                    DECOMPILE · &lt;NO FUNCTION AT CURRENT ADDRESS&gt;
                  </div>
                  <div style={{ color: "#94A3B8", whiteSpace: "nowrap" }}>{"/* No valid Wasm / ELF / PE CODE section found */"}</div>
                  <div style={{ color: "#94A3B8", whiteSpace: "nowrap" }}>{"/* 4 client fns   : AES-256-GCM (0 local keys) */"}</div>
                  <div style={{ color: COLORS.amber, fontWeight: 700, whiteSpace: "nowrap" }}>
                    {"/* 2 Crown Jewels : 0 BYTES IN FILE (Enclave)  */"}
                  </div>
                </div>

                {/* Victory Stamp */}
                <div
                  style={{
                    transform: `scale(${stampScale})`,
                    opacity: stampScale,
                    backgroundColor: `${COLORS.emerald}26`,
                    border: `2px solid ${COLORS.emerald}`,
                    borderRadius: 9,
                    padding: "9px 13px",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    color: "#ECFDF5",
                    fontWeight: 800,
                    fontSize: 12.6,
                    boxShadow: `0 0 22px ${COLORS.emerald}44`,
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <ShieldIcon size={20} color={COLORS.emerald} />
                    <span>GHIDRA + wasm2c + AI: 0% RECOVERED</span>
                  </div>
                  <span style={{ color: COLORS.emerald }}>BLOCKED</span>
                </div>
              </div>
            </div>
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
          backgroundColor: "rgba(15,23,42,0.88)",
          border: `1px solid ${COLORS.border}`,
        }}
      >
        <span>
          Without a plaintext binary or local key, <strong style={{ color: COLORS.text }}>Ghidra, IDA, wasm2c, and frontier LLMs</strong> have zero opcodes to analyze.
        </span>
        <span style={{ fontFamily: FONT_MONO, color: COLORS.emerald, fontWeight: 800, whiteSpace: "nowrap" }}>
          SAVE NOW, DECOMPILE LATER: DEFEATED
        </span>
      </div>
    </div>
  );
};
