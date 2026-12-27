import React from "react";
import {panel} from "./deferred.jsx";
export const CIHealthPanel=panel(()=>import("./ci-health.jsx"),"CIHealthPanel","Jobs and analytics",["ci-health", "read-timing", "analytics", "ci-active-*", "ci-workflow-*", "ci-longest-*"],"load-job-timing");
export function Brand() {
  return (
    <div className="brand">
      gc
      <span>
        Garm capacity
        <br />
        controller
      </span>
    </div>
  );
}
