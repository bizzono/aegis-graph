import React from "react";

export const COLORS = {
  bg: "#050812",
  bgCard: "rgba(13, 19, 36, 0.92)",
  bgPanel: "#0B1120",
  border: "rgba(148, 163, 184, 0.18)",
  borderCyan: "rgba(34, 211, 238, 0.45)",
  borderRed: "rgba(244, 63, 94, 0.55)",
  borderGreen: "rgba(16, 185, 129, 0.55)",
  borderAmber: "rgba(245, 158, 11, 0.6)",
  text: "#F8FAFC",
  textMuted: "#94A3B8",
  textDim: "#64748B",
  cyan: "#22D3EE",
  emerald: "#10B981",
  red: "#F43F5E",
  amber: "#F59E0B",
  violet: "#A78BFA",
};

export const FONT_SANS =
  '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Helvetica, Arial, sans-serif';
export const FONT_MONO =
  '"SF Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace';

export const BackgroundGrid: React.FC<{ accent?: string }> = ({
  accent = COLORS.cyan,
}) => (
  <div
    style={{
      position: "absolute",
      inset: 0,
      backgroundColor: COLORS.bg,
      backgroundImage: `
        radial-gradient(circle at 18% 20%, ${accent}18 0%, transparent 42%),
        radial-gradient(circle at 82% 80%, #6366F118 0%, transparent 45%),
        linear-gradient(rgba(148,163,184,0.05) 1px, transparent 1px),
        linear-gradient(90deg, rgba(148,163,184,0.05) 1px, transparent 1px)
      `,
      backgroundSize: "100% 100%, 100% 100%, 36px 36px, 36px 36px",
    }}
  />
);

export const HeaderBar: React.FC<{
  stepTag: string;
  title: string;
  accent: string;
  rightBadge?: string;
}> = ({ stepTag, title, accent, rightBadge }) => (
  <div
    style={{
      display: "flex",
      alignItems: "center",
      justifyContent: "space-between",
      padding: "24px 44px 12px 44px",
      zIndex: 10,
      position: "relative",
    }}
  >
    <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
      <div
        style={{
          padding: "6px 14px",
          borderRadius: 999,
          border: `1px solid ${accent}88`,
          backgroundColor: `${accent}18`,
          color: accent,
          fontFamily: FONT_MONO,
          fontSize: 13,
          fontWeight: 700,
          letterSpacing: "0.06em",
          whiteSpace: "nowrap",
          flexShrink: 0,
        }}
      >
        {stepTag}
      </div>
      <div
        style={{
          color: COLORS.text,
          fontFamily: FONT_SANS,
          fontSize: 20,
          fontWeight: 800,
          letterSpacing: "-0.02em",
          whiteSpace: "nowrap",
        }}
      >
        {title}
      </div>
    </div>
    {rightBadge && (
      <div
        style={{
          fontFamily: FONT_MONO,
          fontSize: 13,
          fontWeight: 700,
          color: COLORS.textMuted,
          padding: "6px 14px",
          borderRadius: 8,
          backgroundColor: "rgba(15,23,42,0.85)",
          border: `1px solid ${COLORS.border}`,
          whiteSpace: "nowrap",
          flexShrink: 0,
        }}
      >
        {rightBadge}
      </div>
    )}
  </div>
);

export const ShieldIcon: React.FC<{ size?: number; color?: string }> = ({
  size = 24,
  color = COLORS.emerald,
}) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
    <path
      d="M12 2L4 5.5V11.5C4 16.8 7.4 21.5 12 23C16.6 21.5 20 16.8 20 11.5V5.5L12 2Z"
      stroke={color}
      strokeWidth="2"
      fill={`${color}22`}
    />
    <path
      d="M8.5 12.2L10.8 14.5L15.8 9.5"
      stroke={color}
      strokeWidth="2.2"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
  </svg>
);

export const AlertIcon: React.FC<{ size?: number; color?: string }> = ({
  size = 24,
  color = COLORS.red,
}) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
    <path
      d="M12 3L2 20H22L12 3Z"
      stroke={color}
      strokeWidth="2"
      fill={`${color}22`}
      strokeLinejoin="round"
    />
    <path d="M12 9V14" stroke={color} strokeWidth="2.2" strokeLinecap="round" />
    <circle cx="12" cy="17.2" r="1.2" fill={color} />
  </svg>
);

export const CrownIcon: React.FC<{ size?: number; color?: string }> = ({
  size = 22,
  color = COLORS.amber,
}) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
    <path
      d="M3 18L5 7L10 12L12 5L14 12L19 7L21 18H3Z"
      stroke={color}
      strokeWidth="2"
      fill={`${color}28`}
      strokeLinejoin="round"
    />
  </svg>
);

export const LockIcon: React.FC<{ size?: number; color?: string }> = ({
  size = 20,
  color = COLORS.cyan,
}) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none">
    <rect
      x="5"
      y="11"
      width="14"
      height="10"
      rx="2"
      stroke={color}
      strokeWidth="2"
      fill={`${color}22`}
    />
    <path
      d="M8 11V7C8 4.8 9.8 3 12 3C14.2 3 16 4.8 16 7V11"
      stroke={color}
      strokeWidth="2"
      strokeLinecap="round"
    />
  </svg>
);
