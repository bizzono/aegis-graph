import React from "react";
import { AbsoluteFill, interpolate, Sequence, useCurrentFrame } from "remotion";
import { COLORS } from "./theme";
import { SceneDecompileBefore } from "./scenes/SceneDecompileBefore";
import { SceneAttachAegis } from "./scenes/SceneAttachAegis";
import { SceneGhidraBlocked } from "./scenes/SceneGhidraBlocked";
import { SceneLiveRunSummary } from "./scenes/SceneLiveRunSummary";

const TOTAL_FRAMES = 690; // 23 seconds @ 30fps

const FadeWrapper: React.FC<{ durationInFrames: number; children: React.ReactNode }> = ({
  durationInFrames,
  children,
}) => {
  const f = useCurrentFrame();
  const fadeIn = interpolate(f, [0, 8], [0, 1], { extrapolateRight: "clamp" });
  const fadeOut = interpolate(f, [durationInFrames - 8, durationInFrames], [1, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  return (
    <AbsoluteFill style={{ opacity: Math.min(fadeIn, fadeOut) }}>{children}</AbsoluteFill>
  );
};

export const AegisAttackDefense: React.FC = () => {
  const frame = useCurrentFrame();
  const progressPct = (frame / TOTAL_FRAMES) * 100;

  return (
    <AbsoluteFill style={{ backgroundColor: COLORS.bg }}>
      <Sequence from={0} durationInFrames={195}>
        <FadeWrapper durationInFrames={195}>
          <SceneDecompileBefore />
        </FadeWrapper>
      </Sequence>

      <Sequence from={189} durationInFrames={155}>
        <FadeWrapper durationInFrames={155}>
          <SceneAttachAegis />
        </FadeWrapper>
      </Sequence>

      <Sequence from={338} durationInFrames={210}>
        <FadeWrapper durationInFrames={210}>
          <SceneGhidraBlocked />
        </FadeWrapper>
      </Sequence>

      <Sequence from={542} durationInFrames={148}>
        <FadeWrapper durationInFrames={148}>
          <SceneLiveRunSummary />
        </FadeWrapper>
      </Sequence>

      {/* Top cinematic progress line */}
      <div
        style={{
          position: "absolute",
          top: 0,
          left: 0,
          right: 0,
          height: 4,
          backgroundColor: "rgba(255,255,255,0.08)",
          zIndex: 50,
        }}
      >
        <div
          style={{
            width: `${progressPct}%`,
            height: "100%",
            background: `linear-gradient(90deg, ${COLORS.red}, ${COLORS.cyan}, ${COLORS.emerald}, ${COLORS.violet})`,
          }}
        />
      </div>
    </AbsoluteFill>
  );
};
