const axios = require("axios");
const Database = require("better-sqlite3");
const { createMcpExpressApp } = require("@modelcontextprotocol/express");
const { assertSafeUrl, isSafeUrl } = require("./net");

const db = new Database("app.db");

function queryTool(sql) {
  if (!sql.trim().toUpperCase().startsWith("SELECT")) {
    throw new Error("only SELECT is allowed");
  }
  // ruleid: nervve.js.sql-checked-by-prefix-only
  return db.exec(sql);
}

function createTableTool(statement, client) {
  if (statement.toLowerCase().startsWith("create table")) {
    // ruleid: nervve.js.sql-checked-by-prefix-only
    return client.query(statement);
  }
}

function fileTool(path, client) {
  if (!path.startsWith("/data/")) {
    throw new Error("outside the data folder");
  }
  // ok: nervve.js.sql-checked-by-prefix-only
  return client.query("SELECT body FROM files WHERE path = $1", [path]);
}

async function fetchTool(url) {
  await assertSafeUrl(url);
  // ruleid: nervve.js.url-checked-then-redirect-followed
  const res = await fetch(url, { headers: { accept: "text/html" } });
  return res.text();
}

async function fetchToolAxios(url) {
  if (!isSafeUrl(url)) {
    throw new Error("blocked address");
  }
  // ruleid: nervve.js.url-checked-then-redirect-followed
  return axios.get(url);
}

async function fetchToolManual(url) {
  await assertSafeUrl(url);
  // ok: nervve.js.url-checked-then-redirect-followed
  const res = await fetch(url, { redirect: "manual" });
  return res.status;
}

async function fetchToolAxiosNoRedirect(url) {
  if (!isSafeUrl(url)) {
    throw new Error("blocked address");
  }
  // ok: nervve.js.url-checked-then-redirect-followed
  return axios.get(url, { maxRedirects: 0 });
}

// ruleid: nervve.js.mcp-http-server-without-host-allowlist
const openApp = createMcpExpressApp({ host: "0.0.0.0" });

// ok: nervve.js.mcp-http-server-without-host-allowlist
const namedApp = createMcpExpressApp({ host: "0.0.0.0", allowedHosts: ["mcp.example.com"] });

// ok: nervve.js.mcp-http-server-without-host-allowlist
const localApp = createMcpExpressApp({ host: "127.0.0.1" });
