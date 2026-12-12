// Copyright (c) 2026 Sudheer Kumar.
// SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"use strict";
const vscode = require("vscode");
const cp = require("child_process");
const L = require("./lib");

let diag, bar, timer, ctxRef;

const cfg = () => vscode.workspace.getConfiguration("ratflea");
const sevOf = s => ({critical: 0, high: 0, medium: 1, low: 2, info: 3})[s] ?? 1;   // DiagnosticSeverity: error, warning, info, hint

function gitRemote(folder) {
  try { return cp.execSync("git config --get remote.origin.url", {cwd: folder, encoding: "utf8", timeout: 3000}); } catch (e) { return ""; }
}

async function call(path, opts = {}) {
  const url = cfg().get("url").replace(/\/$/, "");
  const key = await ctxRef.secrets.get("ratflea.key");
  if (!url) throw new Error("Set ratflea.url in settings first.");
  if (!key) throw new Error("Run “RAT Flea DevSec: Set API key” first.");
  const r = await fetch(url + path, {...opts, headers: {"X-API-Key": key, "Content-Type": "application/json"}});
  if (!r.ok) throw new Error(`The server answered ${r.status}${r.status === 401 ? " (check the API key)" : ""}`);
  return r.json();
}

async function refresh() {
  const folder = vscode.workspace.workspaceFolders?.[0];
  if (!folder) return;
  const repo = L.repoName(cfg().get("repository"), folder.uri.fsPath, gitRemote(folder.uri.fsPath));
  try {
    const min = cfg().get("minSeverity");
    const r = await call(`/api/findings?repo=${encodeURIComponent(repo)}&status=open&limit=1000`);
    diag.clear();
    for (const [path, list] of L.groupByFile(r.items, min)) {
      const uri = vscode.Uri.joinPath(folder.uri, path);
      diag.set(uri, list.map(f => {
        const line = Math.max(0, (f.line || 1) - 1);
        const d = new vscode.Diagnostic(new vscode.Range(line, 0, line, 200), L.message(f), sevOf(f.severity));
        d.source = "RAT Flea DevSec";
        d.code = {value: f.rule_id || f.cve || f.id, target: vscode.Uri.parse(`${cfg().get("url").replace(/\/$/, "")}/#findings?q=${encodeURIComponent(f.cve || f.rule_id || "")}`)};
        return d;
      }));
    }
    bar.text = "$(shield) " + L.statusText(L.counts(r.items, min)).replace("RAT Flea: ", "");
    bar.tooltip = `RAT Flea DevSec · repository ${repo}`;
    bar.show();
  } catch (e) {
    bar.text = "$(shield) RAT Flea: not connected"; bar.tooltip = String(e.message || e); bar.show();
  }
}

async function fixAll() {
  const folder = vscode.workspace.workspaceFolders?.[0];
  if (!folder) return;
  const repo = L.repoName(cfg().get("repository"), folder.uri.fsPath, gitRemote(folder.uri.fsPath));
  try {
    const pv = await call("/api/v1/autofix/bulk", {method: "POST", body: JSON.stringify({repo})});
    const doc = await vscode.workspace.openTextDocument({language: "diff", content: pv.diff || "No change."});
    await vscode.window.showTextDocument(doc, {preview: true});
    vscode.window.showInformationMessage(`${pv.fixes} fix(es) in ${pv.files} file(s). Open the pull request from the console (Repositories, Fix all).`);
  } catch (e) { vscode.window.showErrorMessage(String(e.message || e)); }
}

function activate(ctx) {
  ctxRef = ctx;
  diag = vscode.languages.createDiagnosticCollection("ratflea");
  bar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 10);
  bar.command = "ratflea.refresh";
  ctx.subscriptions.push(diag, bar,
    vscode.commands.registerCommand("ratflea.refresh", refresh),
    vscode.commands.registerCommand("ratflea.fixAll", fixAll),
    vscode.commands.registerCommand("ratflea.setKey", async () => {
      const k = await vscode.window.showInputBox({prompt: "RAT Flea DevSec API key (read access is enough for findings)", password: true, ignoreFocusOut: true});
      if (k) { await ctx.secrets.store("ratflea.key", k); refresh(); }
    }),
    vscode.commands.registerCommand("ratflea.openFinding", () => vscode.env.openExternal(vscode.Uri.parse(cfg().get("url") + "/#findings"))));
  const arm = () => { clearInterval(timer); const m = cfg().get("refreshMinutes"); if (m > 0) timer = setInterval(refresh, m * 60000); };
  ctx.subscriptions.push(vscode.workspace.onDidChangeConfiguration(e => { if (e.affectsConfiguration("ratflea")) { arm(); refresh(); } }), {dispose: () => clearInterval(timer)});
  arm(); refresh();
}

function deactivate() { clearInterval(timer); }
module.exports = {activate, deactivate};
