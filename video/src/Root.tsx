import React from "react";
import { Composition } from "remotion";
import { AegisAttackDefense } from "./AegisDemo";
import { SceneAttacksBlocked } from "./scenes/SceneAttacksBlocked";
import { SceneEnclaveFlow } from "./scenes/SceneEnclaveFlow";

export const RemotionRoot: React.FC = () => {
  return (
    <>
      <Composition
        id="AegisAttackDefense"
        component={AegisAttackDefense}
        durationInFrames={690}
        fps={30}
        width={1280}
        height={720}
      />
      <Composition
        id="AegisAttacksBlocked"
        component={SceneAttacksBlocked}
        durationInFrames={155}
        fps={30}
        width={1280}
        height={720}
      />
      <Composition
        id="AegisEnclaveFlow"
        component={SceneEnclaveFlow}
        durationInFrames={175}
        fps={30}
        width={1280}
        height={720}
      />
    </>
  );
};
