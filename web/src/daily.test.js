import test from "node:test";
import assert from "node:assert/strict";
import React from "react";
import {renderToStaticMarkup} from "react-dom/server";
import {createServer} from "vite";

test("daily commissioning separates host policy from backend evidence and authority",async t=>{
  const server=await createServer({server:{middlewareMode:true,hmr:false}});
  t.after(()=>server.close());
  const {Daily}=await server.ssrLoadModule("/src/daily.jsx");
  const allocation={budget:{runners:2},allocated:{runners:1}};
  const render=(stage,at)=>{
    const hosts=[{...allocation,id:"orchard",mode:"enabled",observed_at:at,writer_rollout:stage}];
    const data={hosts,global:allocation,events:[],pools:[],observed_at:"2026-02-01T10:01:25Z"};
    return renderToStaticMarkup(React.createElement(Daily,{hosts,data,settings:{percent:90}}));
  };
  for(const [stage,action] of [
    ["initial_only","first original only"],
    ["successor_approval","obtain separate writer approval"],
    ["held","Review host eligibility"],
    ["mixed","Policies differ on this host"],
    ["full_policy","Policy alone cannot establish turnover"],
    [undefined,"Request a current policy observation"],
    ["unexpected","Request a current policy observation"],
  ]){
    const html=render(stage,"2026-02-01T10:00:01Z");
    assert.ok(html.includes(action),stage);
    assert.match(html,/Backend age at snapshot · 1m 24s/);
    assert.match(html,/Health unknown/);
    assert.match(html,/Unattended operation is unverified/);
    assert.match(html,/Runner states unknown/);
    assert.match(html,/Runner storage unknown/);
  }
  for(const at of [undefined,"invalid","2026-02-01T10:01:26Z"]){
    assert.match(render(undefined,at),/Backend age unknown/);
  }
});
