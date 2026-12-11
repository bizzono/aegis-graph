import React from "react";
import { interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import {
  AlertIcon,
  BackgroundGrid,
  COLORS,
  FONT_MONO,
  FONT_SANS,
  HeaderBar,
  ShieldIcon,
} from "../theme";

interface AttackCard {
  id: string;
  title: string;
  cmd: string;
  triggerFrame: number;
  errorCode: string;
  defenseText: string;
}

const ATTACKS: AttackCard[] = [
  {
    id: "offline",
    title: "ATTACK 1 · Offline AI Decompiler",
    cmd: "aegis recover --bundle app.aegis --offline",
    triggerFrame: 12,
    errorCode: "AEGIS_DENIED_OFFLINE",
    defenseText: "0 local keys · 0% functions · 0% IP constants recovered",
  },
  {
    id: "scope",
    title: "ATTACK 2 · Stolen role=runtime Cert",
    cmd: "POST /v1/audit/unwrap-topology (runtime.crt.pem)",
    triggerFrame: 42,
    errorCode: "403 SCOPE_VIOLATION",
    defenseText: "Strict X.509 SAN claim check — role=auditor required",
  },
  {
    id: "debugger",
    title: "ATTACK 3 · Root Host Debugger Attach",
    cmd: "lldb / gdb attached (P_TRACED / TracerPid != 0)",
    triggerFrame: 72,
    errorCode: "403 TEE_DEBUGGER_DENIED",
    defenseText: "Signed TEE quote flags tracer — CA revokes lease instantly",
  },
  {
    id: "exfil",
    title: "ATTACK 4 · Crown-Jewel Exfil & Bulk Scrape",
    cmd: "POST /v1/lease { target_id: crown_jewel_fn }",
    triggerFrame: 102,
    errorCode: "403 CROWN_JEWEL_ENCLAVE_ONLY",
    defenseText: "0 bytes on client + 429 RATE_LIMITED + live CRL kill-switch",
  },
];

export const SceneAttacksBlocked: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();

  const blockedCount = ATTACKS.filter((a) => frame >= a.triggerFrame + 16).length;

  return (
    <div style={{ width: "100%", height: "100%", position: "relative", overflow: "hidden" }}>
      <BackgroundGrid accent={COLORS.emerald} />
      <HeaderBar
        stepTag="03 · RED-TEAM ATTACKS"
        title="Attacker Tries 4 Real Exploit Paths — All Cryptographically Blocked"
        accent={COLORS.red}
        rightBadge={`BLOCKED: ${blockedCount} / 4`}
      />

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "1fr 1fr",
          gap: 20,
          padding: "16px 44px",
          position: "relative",
          zIndex: 5,
        }}
      >
        {ATTACKS.map((atk) => {
          const enter = spring({
            frame: Math.max(0, frame - atk.triggerFrame),
            fps,
            config: { damping: 14 },
          });
          const shieldHit = spring({
            frame: Math.max(0, frame - (atk.triggerFrame + 16)),
            fps,
            config: { damping: 10, stiffness: 200 },
          });
          const beamProgress = interpolate(
            frame,
            [atk.triggerFrame, atk.triggerFrame + 16],
            [0, 1],
            { extrapolateLeft: "clamp", extrapolateRight: "clamp" }
          );

          const isBlocked = frame >= atk.triggerFrame + 16;

          return (
            <div
              key={atk.id}
              style={{
                opacity: enter,
                transform: `translateY(${(1 - enter) * 18}px)`,
                borderRadius: 16,
                backgroundColor: COLORS.bgCard,
                border: `1.5px solid ${isBlocked ? COLORS.borderGreen : COLORS.borderRed}`,
                padding: 20,
                display: "flex",
                flexDirection: "column",
                justifyContent: "space-between",
                height: 222,
                boxShadow: isBlocked
                  ? `0 0 28px ${COLORS.emerald}1A`
                  : `0 0 24px ${COLORS.red}1E`,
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
                    <AlertIcon size={20} color={COLORS.red} />
                    <span
                      style={{
                        fontFamily: FONT_SANS,
                        fontSize: 16.5,
                        fontWeight: 800,
                        color: COLORS.text,
                      }}
                    >
                      {atk.title}
                    </span>
                  </div>
                  <div
                    style={{
                      transform: `scale(${0.8 + shieldHit * 0.2})`,
                      opacity: shieldHit,
                      display: "flex",
                      alignItems: "center",
                      gap: 6,
                      padding: "4px 10px",
                      borderRadius: 999,
                      backgroundColor: `${COLORS.emerald}22`,
                      border: `1px solid ${COLORS.emerald}`,
                      color: COLORS.emerald,
                      fontFamily: FONT_MONO,
                      fontSize: 12,
                      fontWeight: 800,
                    }}
                  >
                    <ShieldIcon size={15} color={COLORS.emerald} />
                    DENIED
                  </div>
                </div>

                {/* Attacker command box */}
                <div
                  style={{
                    fontFamily: FONT_MONO,
                    fontSize: 12.5,
                    color: "#FDA4AF",
                    backgroundColor: "#060B18",
                    padding: "9px 12px",
                    borderRadius: 8,
                    border: `1px solid ${COLORS.red}44`,
                    marginBottom: 12,
                  }}
                >
                  $ {atk.cmd}
                </div>

                {/* Animated attack progress bar hitting shield */}
                <div
                  style={{
                    height: 6,
                    borderRadius: 999,
                    backgroundColor: "#1E293B",
                    overflow: "hidden",
                    marginBottom: 12,
                  }}
                >
                  <div
                    style={{
                      width: `${beamProgress * 100}%`,
                      height: "100%",
                      backgroundColor: isBlocked ? COLORS.emerald : COLORS.red,
                    }}
                  />
                </div>
              </div>

              {/* CA Shield response */}
              <div
                style={{
                  opacity: shieldHit,
                  transform: `translateY(${(1 - shieldHit) * 8}px)`,
                  padding: "10px 12px",
                  borderRadius: 10,
                  backgroundColor: `${COLORS.emerald}16`,
                  border: `1px solid ${COLORS.emerald}66`,
                }}
              >
                <div
                  style={{
                    fontFamily: FONT_MONO,
                    fontSize: 13,
                    fontWeight: 800,
                    color: COLORS.emerald,
                  }}
                >
                  {atk.errorCode}
                </div>
                <div
                  style={{
                    fontFamily: FONT_SANS,
                    fontSize: 13,
                    color: "#D1FAE5",
                    marginTop: 2,
                  }}
                >
                  {atk.defenseText}
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Bottom Hash-Chained Audit Log Bar */}
      <div
        style={{
          position: "absolute",
          bottom: 24,
          left: 44,
          right: 44,
          padding: "12px 20px",
          borderRadius: 12,
          backgroundColor: "rgba(15,23,42,0.88)",
          border: `1px solid ${COLORS.borderGreen}`,
          display: "flex",
          justifyContent: "space-between",
          fontFamily: FONT_MONO,
          fontSize: 13,
          color: "#A7F3D0",
        }}
      >
        <span>
          [AUDIT.JSONL] Every denied probe is cryptographically hash-chained &amp; triggers live
          CRL revocation (aegis revoke-cert)
        </span>
        <span style={{ color: COLORS.emerald, fontWeight: 800 }}>0% IP LEAKED</span>
      </div>
    </div>
  );
};
