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

export const SceneAttachAegis: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const leftIn = spring({ frame, fps, config: { damping: 16 } });
  const card1In = spring({ frame: Math.max(0, frame - 20), fps, config: { damping: 15 } });
  const card2In = spring({ frame: Math.max(0, frame - 42), fps, config: { damping: 14 } });

  const entropy = interpolate(frame, [10, 95], [4.40, 7.98], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  return (
    <div style={{ width: "100%", height: "100%", position: "relative", overflow: "hidden" }}>
      <BackgroundGrid accent={COLORS.cyan} />
      <HeaderBar
        stepTag="02 · ATTACH AEGIS-GRAPH"
        title="One Command: 3-Layer Encryption + Crown-Jewel Enclave Stripping"
        accent={COLORS.cyan}
        rightBadge="zero_local_secrets: true"
      />

      <div
        style={{
          display: "flex",
          gap: 22,
          padding: "10px 44px",
          height: 552,
          position: "relative",
          zIndex: 5,
        }}
      >
        {/* Left: Real verbatim aegis protect CLI output */}
        <div
          style={{
            flex: 1.05,
            borderRadius: 16,
            backgroundColor: COLORS.bgCard,
            border: `1.5px solid ${COLORS.borderCyan}`,
            padding: 18,
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
            opacity: leftIn,
            transform: `translateX(${(1 - leftIn) * -24}px)`,
            boxShadow: `0 0 32px ${COLORS.cyan}1A`,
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
              <span style={{ fontFamily: FONT_MONO, fontSize: 14, fontWeight: 800, color: COLORS.cyan }}>
                TERMINAL · PROTECT THE SAME BINARY
              </span>
              <span
                style={{
                  fontFamily: FONT_MONO,
                  fontSize: 11.5,
                  color: COLORS.emerald,
                  padding: "3px 8px",
                  borderRadius: 6,
                  backgroundColor: `${COLORS.emerald}1E`,
                  fontWeight: 700,
                }}
              >
                ECIES P-256 + AES-256-GCM
              </span>
            </div>

            <div
              style={{
                backgroundColor: "#060B18",
                borderRadius: 10,
                padding: "13px 15px",
                border: `1px solid ${COLORS.border}`,
                fontFamily: FONT_MONO,
                fontSize: 12.2,
                lineHeight: 1.62,
                color: "#CBD5E1",
              }}
            >
              <div>
                <span style={{ color: COLORS.emerald }}>$</span>{" "}
                <span style={{ color: COLORS.cyan, fontWeight: 700 }}>aegis protect</span> \
              </div>
              <div style={{ paddingLeft: 14 }}>--input vault_stripped.wasm \</div>
              <div style={{ paddingLeft: 14 }}>--output rust_vault.aegis \</div>
              <div style={{ paddingLeft: 14 }}>
                <span style={{ color: COLORS.amber, fontWeight: 700 }}>--auto-crown-jewels 2</span>
              </div>

              <div style={{ marginTop: 10, color: COLORS.emerald, fontWeight: 700 }}>
                Protected binary written to rust_vault.aegis
              </div>
              <div>
                <span style={{ color: COLORS.textDim }}>  layer1_functions   :</span> 6 (
                <span style={{ color: COLORS.cyan }}>client_leased=4</span>,{" "}
                <span style={{ color: COLORS.amber, fontWeight: 700 }}>enclave_only=2</span>)
              </div>
              <div>
                <span style={{ color: COLORS.textDim }}>  layer2_call_edges  :</span> 13 (shattered &amp; encrypted)
              </div>
              <div>
                <span style={{ color: COLORS.textDim }}>  layer3_signatures  :</span> 6 (encrypted)
              </div>
              <div>
                <span style={{ color: COLORS.textDim }}>  enclave_vault      :</span> ca_state/enclave_vault.json
              </div>
              <div>
                <span style={{ color: COLORS.textDim }}>  exports (encrypted):</span> [&quot;compute_batch_audit&quot;, &quot;evaluate_vault_score&quot;]
              </div>
              <div>
                <span style={{ color: COLORS.textDim }}>  zero_local_secrets :</span>{" "}
                <span style={{ color: COLORS.emerald, fontWeight: 800 }}>true (ephemeral DEKs zeroized)</span>
              </div>
            </div>
          </div>

          <div
            style={{
              padding: "11px 14px",
              borderRadius: 10,
              backgroundColor: `${COLORS.cyan}14`,
              border: `1px solid ${COLORS.borderCyan}`,
              fontFamily: FONT_SANS,
              fontSize: 13.5,
              color: "#E2E8F0",
              lineHeight: 1.45,
            }}
          >
            Every function, call edge, and type signature gets a <strong style={{ color: COLORS.cyan }}>unique ephemeral AES-256-GCM DEK</strong> wrapped under your CA/KMS public key. Plaintext DEKs are wiped from RAM immediately.
          </div>
        </div>

        {/* Right: Exact Verbatim JSON Inside rust_vault.aegis */}
        <div style={{ flex: 1.0, display: "flex", flexDirection: "column", gap: 14 }}>
          {/* Card 1: Client-Leased Encrypted Function */}
          <div
            style={{
              opacity: card1In,
              transform: `translateX(${(1 - card1In) * 28}px)`,
              borderRadius: 14,
              backgroundColor: COLORS.bgCard,
              border: `1.5px solid ${COLORS.borderCyan}`,
              padding: 16,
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
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <LockIcon size={17} color={COLORS.cyan} />
                <span style={{ fontFamily: FONT_MONO, fontSize: 13, fontWeight: 800, color: COLORS.cyan }}>
                  INSIDE rust_vault.aegis (4 CLIENT FUNCTIONS)
                </span>
              </div>
              <span
                style={{
                  fontFamily: FONT_MONO,
                  fontSize: 11,
                  color: COLORS.emerald,
                  backgroundColor: `${COLORS.emerald}20`,
                  padding: "3px 8px",
                  borderRadius: 6,
                  fontWeight: 700,
                }}
              >
                0 LOCAL KEYS
              </span>
            </div>
            <pre
              style={{
                margin: 0,
                backgroundColor: "#060B18",
                borderRadius: 8,
                padding: "10px 12px",
                border: `1px solid ${COLORS.border}`,
                fontFamily: FONT_MONO,
                fontSize: 11.5,
                lineHeight: 1.5,
                color: "#CBD5E1",
                overflow: "hidden",
              }}
            >
{`{
  "opaque_fn_id": "fn_44e09b1df7723b26",
  "execution_locality": "client_leased",
  "ciphertext_b64": "O6ZhmrAmS9pHeqkTYiwS6xaz51b9a3wZ...",
  "wrapped_dek": { "scheme": "ecies-p256-aes256gcm" }
}`}
            </pre>
          </div>

          {/* Card 2: Enclave-Only Crown Jewel (0 bytes on client!) */}
          <div
            style={{
              flex: 1,
              opacity: card2In,
              transform: `translateX(${(1 - card2In) * 32}px)`,
              borderRadius: 14,
              backgroundColor: COLORS.bgCard,
              border: `2px solid ${COLORS.amber}`,
              padding: 16,
              display: "flex",
              flexDirection: "column",
              justifyContent: "space-between",
              boxShadow: `0 0 32px ${COLORS.amber}22`,
            }}
          >
            <div>
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  marginBottom: 8,
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <CrownIcon size={20} color={COLORS.amber} />
                  <span style={{ fontFamily: FONT_MONO, fontSize: 13, fontWeight: 800, color: COLORS.amber }}>
                    CROWN JEWELS (mix_integrity_tag, apply_risk_haircut)
                  </span>
                </div>
              </div>
              <pre
                style={{
                  margin: 0,
                  backgroundColor: "#060B18",
                  borderRadius: 8,
                  padding: "11px 13px",
                  border: `1px solid ${COLORS.amber}66`,
                  fontFamily: FONT_MONO,
                  fontSize: 12.2,
                  lineHeight: 1.55,
                  color: "#FEF3C7",
                }}
              >
{`{
  "opaque_fn_id": "fn_26ef87f78e355c60",
  "sig_id": "sig_657d85a789a31e8b",
  "execution_locality": "enclave_only"
}`}
              </pre>
            </div>

            <div
              style={{
                marginTop: 10,
                padding: "9px 12px",
                borderRadius: 8,
                backgroundColor: `${COLORS.amber}1F`,
                border: `1px solid ${COLORS.amber}88`,
                fontFamily: FONT_MONO,
                fontSize: 11.4,
                fontWeight: 800,
                color: COLORS.amber,
                textAlign: "center",
                whiteSpace: "nowrap",
              }}
            >
              PHYSICALLY STRIPPED · 0 BYTES IN CLIENT FILE (CA ENCLAVE ONLY)
            </div>
          </div>
        </div>
      </div>

      {/* Bottom Entropy Bar */}
      <div
        style={{
          position: "absolute",
          bottom: 18,
          left: 44,
          right: 44,
          padding: "10px 18px",
          borderRadius: 10,
          backgroundColor: "rgba(15,23,42,0.88)",
          border: `1px solid ${COLORS.border}`,
          display: "flex",
          alignItems: "center",
          gap: 18,
        }}
      >
        <span style={{ fontFamily: FONT_MONO, fontSize: 13, color: COLORS.textMuted, whiteSpace: "nowrap" }}>
          PAYLOAD SHANNON ENTROPY:
        </span>
        <div
          style={{
            flex: 1,
            height: 11,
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
        <span style={{ fontFamily: FONT_MONO, fontSize: 13.5, fontWeight: 800, color: COLORS.emerald, whiteSpace: "nowrap" }}>
          {entropy.toFixed(2)} / 8.00 bits/byte
        </span>
      </div>
    </div>
  );
};
