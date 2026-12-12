// Copyright (c) 2026 Sudheer Kumar.
// SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
// Pure logic, no editor dependency, so it can be tested with plain node.
"use strict";

const SEV = ["critical", "high", "medium", "low", "info"];

function repoName(configured, folder, remote) {
  if (configured) return configured;
  if (remote) {
    const m = String(remote).trim().match(/([^/:]+?)(?:\.git)?$/);
    if (m) return m[1];
  }
  return String(folder || "").split(/[\\/]/).filter(Boolean).pop() || "";
}

function keep(f, min) {
  const i = SEV.indexOf(f.severity);
  return i >= 0 && i <= SEV.indexOf(min) && f.file;
}

// Findings with a file, grouped by workspace-relative path. Line is 1-based in the API.
function groupByFile(items, min) {
  const out = new Map();
  for (const f of items || []) {
    if (!keep(f, min)) continue;
    const path = String(f.file).replace(/\\/g, "/").replace(/^\.?\//, "");
    if (!out.has(path)) out.set(path, []);
    out.get(path).push(f);
  }
  return out;
}

function message(f) {
  const bits = [f.title || f.rule_id];
  if (f.cve) bits.push(f.cve);
  if (f.fixed_version) bits.push(`fixed in ${f.fixed_version}`);
  if (f.runtime && f.runtime.exploitable_here) bits.push("exploitable here: running and reachable from outside");
  else if (f.runtime && f.runtime.running) bits.push("running in " + (f.runtime.clusters || []).join(", "));
  if (f.kev) bits.push("known to be exploited");
  return bits.join(" · ");
}

function counts(items, min) {
  const c = {total: 0, exploitable: 0};
  for (const f of items || []) {
    if (!keep(f, min)) continue;
    c.total++;
    if (f.runtime && f.runtime.exploitable_here) c.exploitable++;
  }
  return c;
}

function statusText(c) {
  if (!c.total) return "RAT Flea: no open findings";
  return `RAT Flea: ${c.total} finding${c.total === 1 ? "" : "s"}` + (c.exploitable ? `, ${c.exploitable} exploitable here` : "");
}

module.exports = {SEV, repoName, keep, groupByFile, message, counts, statusText};
