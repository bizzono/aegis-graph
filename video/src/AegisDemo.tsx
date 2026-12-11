import React from "react";
import { AbsoluteFill, interpolate, Sequence, useCurrentFrame } from "remotion";
import { COLORS } from "./theme";
import { SceneThreat } from "./scenes/SceneThreat";
import { SceneShatter } from "./scenes/SceneShatter";
import { SceneAttacksBlocked } from "./scenes/SceneAttacksBlocked";
import { SceneEnclaveFlow } from "./scenes/SceneEnclaveFlow";
import { SceneAuditorSummary } from "./scenes/SceneAuditorSummary";

const TOTAL_FRAMES = 600; // 20 seconds @ 30fps

const FadeWrapper: React.FC<{ durationInFrames: number; children: React.ReactNode }> = ({
  durationInFrames,
  children,
}) => {
  const f = useCurrentFrame();
  const fadeIn = interpolate(f, [0, 10], [0, 1], { extrapolateRight: "clamp" });
  const fadeOut = interpolate(f, [durationInFrames - 10, durationInFrames], [1, 0], {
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
      <Sequence from={0} durationInFrames={125}>
        <FadeWrapper durationInFrames={125}>
          <SceneThreat />
        </FadeWrapper>
      </Sequence>

      <Sequence from={120} durationInFrames={125}>
        <FadeWrapper durationInFrames={125}>
          <SceneShatter />
        </FadeWrapper>
      </Sequence>

      <Sequence from={240} durationInFrames={150}>
        <FadeWrapper durationInFrames={150}>
          <SceneAttacksBlocked />
        </FadeWrapper>
      </Sequence>

      <Sequence from={385} durationInFrames={140}>
        <FadeWrapper durationInFrames={140}>
          <SceneEnclaveFlow />
        </FadeWrapper>
      </Sequence>

      <Sequence from={520} durationInFrames={80}>
        <FadeWrapper durationInFrames={80}>
          <SceneAuditorSummary />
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
            background: `linear-gradient(90deg, ${COLORS.red}, ${COLORS.amber}, ${COLORS.cyan}, ${COLORS.emerald})`,
          }}
        />
      </div>
    </AbsoluteFill>
  );
};
