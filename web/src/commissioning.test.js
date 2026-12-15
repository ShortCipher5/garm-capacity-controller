import {test} from "node:test";
import assert from "node:assert/strict";
import React from "react";
import {renderToStaticMarkup} from "react-dom/server";
import {createServer} from "vite";

test("readiness distinguishes saved limits, unmatched pools and a writer's blocked route", async () => {
  const server = await createServer({server:{middlewareMode:true,hmr:false},appType:"custom"});
  try {
    const {Commissioning} = await server.ssrLoadModule("/src/commissioning.jsx");
    const {MixPreview} = await server.ssrLoadModule("/src/mix-preview.jsx");
    const props = {
      data:{fleet_console:true,pools:[{id:"first"},{id:"second"}]},
      hosts:[{id:"one",backend_binding_status:"bound_observation",observation_fresh:false}],
      writer:true, canRead:true,
      scopes:{generation:2,revision:8,scopes:[{host:"one",group_id:"build",pool_id:"first",
        repository_id:"repo",size_profile:"heavy",status:"grants_paused"}]},
      scaling:{repositories:[{repository_id:"repo",controller_max_runners:0,
        pools:[{pool_id:"first",placement_hold:"pool_profile_unverified"}]}],
        groups:[{id:"build",limit:{runners:2},charged:{runners:1}}]},
    };
    const html = renderToStaticMarkup(React.createElement(Commissioning,props));
    for (const status of ["New grants paused","Zero runner cap","Fresh reading required",
      "Policy mapping unconfirmed","Verified runner-size mapping required","1 charged · cap 2","Revision 8"]) {
      assert.ok(html.includes(status),status);
    }
    assert.doesNotMatch(html,/<button|<form/);
    const stale = renderToStaticMarkup(React.createElement(Commissioning,{...props,scaling:{...props.scaling,broker_policy_revision:9}}));
    assert.match(stale,/Writer or policy revision changed/);
    assert.doesNotMatch(stale,/New grants paused/);
    const preview = renderToStaticMarkup(React.createElement(MixPreview,{
      server:{budget:{cpu_millis:5000,disk_mib:0},allocated:{cpu_millis:2000}},
      entries:[{cpu_millis:1000,ram_mib:2048,disk_mib:8192,count:2},
        {cpu_millis:4000,ram_mib:8192,disk_mib:16384,count:1}],
    }));
    assert.match(preview,/6000/);
    assert.match(preview,/1000 over/);
    assert.match(preview,/Uncapped/);
  } finally {
    await server.close();
  }
});
