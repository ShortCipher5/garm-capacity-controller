import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("./dashboard.js", import.meta.url), "utf8");
function fixture() {
  const http = [];
  function node(kind) {
    return { kind, children: [], events: {}, style: {}, attrs: {}, value: "",
      addEventListener(name, fn) { this.events[name] = fn; },
      append(...children) { for (const child of children) child.parent = this; this.children.push(...children);
        if (this.kind === "select" && !this.value) this.value = children[0].value; },
      setAttribute(key, value) { this.attrs[key] = value; },
      replaceChildren(...children) { this.children = []; this.append(...children); },
      remove() { this.parent.children = this.parent.children.filter(child => child !== this); },
    };
  }
  const ids = new Map();
  const get = id => { if (!ids.has(id)) ids.set(id, node(id)); return ids.get(id); };
  const ctx = vm.createContext({document:{getElementById:get,createElement:node,createElementNS:(_,kind)=>node(kind),addEventListener(){}},AbortController,setInterval(){},
    fetch: (url, options) => new Promise(resolve => http.push({url,options,resolve})),
  });
  vm.runInContext(source + "\nthis.controls=renderPressureHistoryControl; this.parse=historyRows;", ctx);
  return {ctx,get,http};
}
const capability = {host_pressure_history:{version:1}, hosts:[{host:"node-a"},{host:"node-b"},{host:"x&y"}]};
function point() {
  return {observedAt:"2026-12-05T00:00:00Z",memoryAvailableBytes:{available:true,value:0},
    memoryFullAvg10Hundredths:{available:false,value:0},ioFullAvg10Hundredths:{available:true,value:50},
    hasPredecessor:true,receiptGap:true,bootChanged:true};
}
const response = host => ({status:200,json:async()=>({version:1,host,points:[point()]})});
test("capability absence performs no history IO; explicit load sends authenticated canonical host", async () => {
  const {ctx,get,http}=fixture();
  ctx.controls({hosts:capability.hosts},"fixture",0);
  assert.equal(get("snapshot").children.length,0);
  ctx.controls(capability,"fixture",0);
  assert.equal(http.length,0);
  const [panel]=get("snapshot").children;
  const [label,button,status,results]=panel.children.slice(1);
  assert.equal(label.children[0].children.length,2);
  const pending=button.events.click();
  assert.equal(http[0].url,"/admin/api/v1/observer/host-pressure-history?host=node-a");
  assert.equal(http[0].options.headers.Authorization,"Bearer fixture");
  assert.equal(http[0].options.redirect,"error");
  http[0].resolve(response("node-a"));
  await pending;
  assert.equal(status.textContent,"Recorded readings loaded.");
  assert.equal(results.children[0].textContent,"No comparable consecutive readings.");
  const row=results.children[1].children[2].children[0];
  assert.deepEqual(row.children.map(cell => cell.textContent),["2026-12-05T00:00:00Z","0","Unavailable","0.5","Reporting gap; Restart"]);
  assert.equal(results.children[2].children[1].children.filter(child => child.kind === "circle").length, 1);
  assert.equal(results.children[3].textContent, "Memory full pressure (%): unavailable for this window.");
});
test("selection and token changes abort/ignore unresolved history", async () => {
  const {ctx,get,http}=fixture();
  ctx.controls(capability,"fixture",0);
  const [panel]=get("snapshot").children;
  const [label,button,,results]=panel.children.slice(1);
  const select=label.children[0];
  const first=button.events.click();
  select.value="node-b"; select.events.change();
  assert.equal(http[0].options.signal.aborted,true);
  http[0].resolve(response("node-a")); await first;
  assert.equal(results.hidden,true);
  const second=button.events.click();
  get("token").events.input();
  assert.equal(http[1].options.signal.aborted,true);
  http[1].resolve(response("node-b")); await second;
  assert.equal(get("snapshot").children.length,0);
  assert.equal(results.hidden,true);
});
test("response is host-bound, bounded and versioned", () => {
  const {ctx}=fixture();
  const valid={version:1,host:"node-a",points:[point()]};
  for (const bad of [{...valid,version:2},{...valid,host:"node-b"},
    {...valid,points:Array(121).fill(point())},{...valid,points:[{...point(),receiptGap:"false"}]},
    {...valid,points:[{...point(),privateIdentity:"never render"}]}]) {
    assert.throws(()=>ctx.parse(bad,"node-a"), /Invalid history/);
  }
});

test("a current 401 clears capability and readings; an ordinary 503 does not", async () => {
  const {ctx,get,http}=fixture();
  ctx.controls(capability,"fixture",0);
  const [panel]=get("snapshot").children;
  const [,button,status,results]=panel.children.slice(1);
  const ordinary=button.events.click();
  http[0].resolve({status:503}); await ordinary;
  assert.equal(status.textContent,"Recorded readings are unavailable.");
  assert.equal(get("snapshot").children.length,1);
  const stale=button.events.click();
  const current=button.events.click();
  http[1].resolve({status:401}); await stale;
  assert.equal(get("snapshot").children.length,1);
  http[2].resolve({status:401}); await current;
  assert.equal(get("snapshot").children.length,0);
  assert.equal(get("snapshot").hidden,true);
  assert.equal(results.hidden,true);
  assert.equal(get("status").textContent,"Dashboard token was not accepted.");
});

test("shows signed adjacent changes without treating measured zero as missing", async () => {
  const show = async (points) => {
    const {ctx,get,http}=fixture();
    ctx.controls(capability,"fixture",0);
    const [,button,,results]=get("snapshot").children[0].children.slice(1);
    const pending=button.events.click();
    http[0].resolve({status:200,json:async()=>({version:1,host:"node-a",points})});
    await pending;
    assert.equal(results.hidden,false);
    return results.children[0].textContent;
  };
  const first = {...point(), ioFullAvg10Hundredths:{available:true,value:50}};
  const second = {...first, observedAt:"2026-12-05T00:00:10Z", receiptGap:false, bootChanged:false,
    memoryAvailableBytes:{available:true,value:1048576}, ioFullAvg10Hundredths:{available:true,value:0}};
  assert.equal(await show([first,second]), "Change since previous receipt: Available memory +1.00 MiB; I/O full pressure −0.50 percentage points.");
  const partial = {...second, memoryAvailableBytes:{available:false,value:0}};
  assert.equal(await show([first,partial]), "Change since previous receipt: I/O full pressure −0.50 percentage points.");
  for (const blocked of [{...second,receiptGap:true},{...second,bootChanged:true},
    {...second,hasPredecessor:false},{...second,observedAt:first.observedAt},
    {...partial,ioFullAvg10Hundredths:{available:false,value:0}}]) {
    assert.equal(await show([first,blocked]), "No comparable consecutive readings.");
  }
  const middle = {...first, observedAt:"2026-12-05T00:00:05Z",
    memoryAvailableBytes:{available:false,value:0}, ioFullAvg10Hundredths:{available:false,value:0}};
  assert.equal(await show([first,middle,second]), "No comparable consecutive readings.");
});
