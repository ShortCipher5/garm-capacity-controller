import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import React from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import {createServer} from 'vite';

test('staged disabled pool renders as awaiting activation in the advisory table',async()=>{
 const cacheDir=await mkdtemp(join(tmpdir(),'garm-awaiting-activation-vite-'));
 let server;
 try{
  server=await createServer({cacheDir,server:{middlewareMode:true,hmr:false},appType:'custom'});
  const {AllocationPlanPools}=await server.ssrLoadModule('/src/allocator-plan.jsx');
  const id='11111111-1111-4111-8111-111111111111';
  const row={pool:id,repository:id,supply:null,charged:{cpu_millis:0,ram_mib:0,disk_mib:0,runners:0},cap:2,warm_idle:0,additional:0,additional_warm:0,covered_by_idle:0,covered_by_grant:0,deferred_by_inflight:0};
  const render=(pools)=>renderToStaticMarkup(React.createElement(AllocationPlanPools,{view:{pools}}));
  const active=render([row]);
  assert.doesNotMatch(active,/Awaiting activation/);
  const awaiting=render([{...row,awaiting_activation:true}]);
  assert.match(awaiting,/Awaiting activation: this pool is admitted to the shared budget but still disabled upstream/);
  assert.match(awaiting,/staged or promoted, not active/);
  assert.match(awaiting,/no runners start until a qualified adapter enables it/);
  assert.doesNotMatch(awaiting,/<button|<form|<input/);
 }finally{
  try {await server?.close();} finally {await rm(cacheDir,{recursive:true,force:true});}
 }
});
