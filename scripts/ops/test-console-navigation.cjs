/* Copyright (c) 2026 Sudheer Kumar. SPDX-License-Identifier: AGPL-3.0-only. */
"use strict";
// Exercise real navigation code in a minimal DOM harness, without dependencies or a backend.
const {readFileSync} = require("node:fs");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const path = require("node:path");
const root = path.resolve(__dirname, "..", "..");
const text = readFileSync(path.join(root, "console", "index.html"), "utf8");
const nav = JSON.parse(text.match(/const NAV = (\[.*?\]);/s)[1]);
const enterprise = text.match(/const g = NAV\.find\(.*?items = (\[\[.*?\]\]);/s);
if (enterprise) nav.find(g => g[0] === "Enterprise")[1] = JSON.parse(enterprise[1]);
const code = text.slice(text.indexOf("const NAV_SUBGROUPS ="), text.indexOf("function go(v)"));
const storage = new Map();
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const unescape = s => s.replace(/&amp;/g, "&");
function dom() {
  const input = {value:"", addEventListener(type, f){if(type==="input") this.oninput=f;}};
  const expand = {}, collapse = {};
  const list = {
    nodes: [], markup: "",
    set innerHTML(s) {
      this.nodes.forEach(d=>d.isConnected=false);
      this.markup=s;
      this.nodes=[...s.matchAll(/<details[^>]*data-nav-key="([^"]+)"( open)?>/g)].map(m=>{
        let open=!!m[2], handler;
        return {dataset:{navKey:unescape(m[1])},isConnected:true, get open(){return open;},
          set open(v){open=!!v; if(handler) handler();},addEventListener(type, h){if(type==="toggle")handler=h;}};
      });
    },
    get innerHTML(){return this.markup;},
    querySelectorAll(){return this.nodes;}
  };
  const outer={innerHTML:"",setAttribute(){}};
  return {input,expand,collapse,list,outer,get(s){return {"#nav":outer,"#navSearch":input,"#navSections":list,"#navExpand":expand,"#navCollapse":collapse}[s];}};
}
let d = dom();
const ctx = vm.createContext({
  NAV:nav, MODE:"live", S:{api:{"/api/summary":{kpis:{open_findings:8,blocked_24h:2}}}},
  ICON:{audit:""}, ENT_LOCKED:new Set(enterprise?[]:["eecc","eeunits","eeai","eereports","eechange","eesync","eescim","eedrift","eefit"]),
  esc, $: s=>d.get(s), localStorage:{getItem:k=>storage.get(k)||null,setItem:(k,v)=>storage.set(k,v)}
});
vm.runInContext(code, ctx);
const render = route=>vm.runInContext("renderNav("+JSON.stringify(route)+")", ctx);
const links=()=>[...d.list.markup.matchAll(/<a href="#([^"]+)"/g)].map(m=>m[1]).sort();
const all=nav.filter(g=>g[0]!=="Demo").flatMap(g=>g[1].map(x=>x[0])).sort();
render("welcome");
assert.deepEqual(links(),all,"Each live route remains available exactly once");
assert.equal(d.list.nodes.filter(x=>x.open).length,1);
assert.ok(d.list.markup.includes('href="#welcome" class="on" aria-current="page"'));
d.expand.onclick();
assert.ok(d.list.nodes.every(x=>x.open));
d.collapse.onclick();
assert.ok(d.list.nodes.every(x=>!x.open));
const security=d.list.nodes.find(x=>x.dataset.navKey==="Security");
security.open=true;
const apps=d.list.nodes.find(x=>x.dataset.navKey==="Security/Repository & application");
apps.open=true;
render("repos");
assert.ok(d.list.nodes.find(x=>x.dataset.navKey==="Security").open);
assert.ok(d.list.nodes.find(x=>x.dataset.navKey==="Security/Repository & application").open);
assert.ok(d.list.markup.includes('href="#repos" class="on" aria-current="page"'));
d.input.value="SBOM";d.input.oninput();
assert.deepEqual(links(),["sboms"]);
assert.ok(d.list.nodes.every(x=>x.open));
assert.equal(d.expand.disabled,true);
d.input.value="does-not-exist";d.input.oninput();
assert.equal(links().length,0);
assert.ok(d.list.markup.includes("No matching features."));
d.input.value="";d.input.oninput();
assert.deepEqual(links(),all);
assert.ok(d.list.nodes.find(x=>x.dataset.navKey==="Security/Repository & application").open);
assert.ok(storage.has("myelin.nav.open.v1"));
// A direct link must reveal its own section even after collapse.
d.collapse.onclick();
render("crypto");
assert.ok(d.list.nodes.find(x=>x.dataset.navKey==="Security").open);
assert.ok(d.list.nodes.find(x=>x.dataset.navKey==="Security/Software supply chain").open);
assert.ok(d.list.markup.includes('href="#crypto" class="on" aria-current="page"'));
assert.ok(d.outer.innerHTML.includes("CONSOLE-GUIDE.md"));
ctx.MODE="snapshot";
render("live");
assert.ok(links().includes("live"),"Offline/demo route is preserved");
console.log("PASS: route inventory, edition links, active parents, expand/collapse, search, persisted preferences and demo");
