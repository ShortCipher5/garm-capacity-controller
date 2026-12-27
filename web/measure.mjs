// Offline production asset accounting. Run with Node --experimental-vm-modules
// after npm run build -- --manifest. This never evaluates the application.
import {readFileSync} from "node:fs";
import {gzipSync} from "node:zlib";
import {SourceTextModule} from "node:vm";
import {join} from "node:path";

const dir=process.argv[2]||"dist";
const manifest=JSON.parse(readFileSync(join(dir,".vite/manifest.json")));
function collect(id,seen=new Set()){
 if(seen.has(id))return seen;
 seen.add(id);
 for(const key of manifest[id].imports||[])collect(key,seen);
 return seen;
}
const entry=collect("index.html");
const records=new Map();
for(const [id,item] of Object.entries(manifest)){
 if(!item.file.endsWith(".js"))continue;
 const data=readFileSync(join(dir,item.file));
 const src=data.toString();
 const start=performance.now();
 const compiled=new SourceTextModule(src);
 const cold=performance.now()-start;
 const cachedData=compiled.createCachedData();
 const again=performance.now();
 new SourceTextModule(src,{cachedData});
 records.set(id,[data.length,gzipSync(data).length,cold,performance.now()-again]);
}
function print(name,ids){
 const values=[0,0,0,0];
 for(const id of ids)records.get(id)?.forEach((v,i)=>values[i]+=v);
 console.log([name,...values.map(v=>+v.toFixed(2))].join("\t"));
}
console.log("route\tbytes\tgzip\tcompile_ms\tcode_cache_ms");
print("entry",["index.html"]);
print("initial",entry);
for(const [id,x] of Object.entries(manifest)){
 if(x.isDynamicEntry)print(id,[...collect(id)].filter(k=>!entry.has(k)));
}
