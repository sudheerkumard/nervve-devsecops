"use strict";
const assert = require("assert");
const L = require("../lib");

assert.strictEqual(L.repoName("x", "/a/b", ""), "x");
assert.strictEqual(L.repoName("", "/a/b", "git@github.com:acme/pay-api.git\n"), "pay-api");
assert.strictEqual(L.repoName("", "/a/b", "https://github.com/acme/pay-api"), "pay-api");
assert.strictEqual(L.repoName("", "C:\\work\\shop", ""), "shop");

const items = [
  {severity: "critical", file: "src/a.py", line: 3, title: "Injection", rule_id: "R1", runtime: {exploitable_here: true, running: true, clusters: ["prod"]}},
  {severity: "low", file: "src/a.py", line: 9, title: "Weak"},
  {severity: "high", file: "./req.txt", title: "Dep", cve: "CVE-1", fixed_version: "2.0", kev: true},
  {severity: "high", title: "no file"},
];
const g = L.groupByFile(items, "medium");
assert.deepStrictEqual([...g.keys()].sort(), ["req.txt", "src/a.py"]);
assert.strictEqual(g.get("src/a.py").length, 1);                       // the low one is below the threshold
assert.ok(L.message(items[0]).includes("exploitable here"));
assert.ok(L.message(items[2]).includes("fixed in 2.0") && L.message(items[2]).includes("known to be exploited"));
assert.deepStrictEqual(L.counts(items, "medium"), {total: 2, exploitable: 1});
assert.strictEqual(L.statusText({total: 0, exploitable: 0}), "RAT Flea: no open findings");
assert.strictEqual(L.statusText({total: 1, exploitable: 0}), "RAT Flea: 1 finding");
console.log("ok");
