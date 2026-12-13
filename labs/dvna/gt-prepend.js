// Ground-truth instrumentation for DVNA, loaded with `node -r ./gt-prepend.js`.
//
// 1. Tags every SQL statement with the gateway request that caused it, so the
//    MariaDB general log can be grouped per request — the same contract the
//    SQLi-Labs shim uses (`SET @gt_req='<id>'`).
// 2. Works without touching DVNA source: request id comes from the
//    X-GT-Request-ID header the gateway forwards, carried through async calls
//    with AsyncLocalStorage, and injected by wrapping mysql2's Connection.query.
"use strict";

const { AsyncLocalStorage } = require("async_hooks");
const store = new AsyncLocalStorage();

// --- carry the request id through every async branch of a request ---
const http = require("http");
const origEmit = http.Server.prototype.emit;
http.Server.prototype.emit = function (type, req, res) {
  if (type === "request" && req && req.headers) {
    const rid = req.headers["x-gt-request-id"] || "";
    if (rid) {
      return store.run(rid, () => origEmit.call(this, type, req, res));
    }
  }
  return origEmit.apply(this, arguments);
};

// AsyncLocalStorage does not survive every hop of express/passport's middleware
// chain (session deserialization and Bluebird scheduling break it), so re-enter
// the context at each router layer. Without this, queries issued by the route
// handler arrive with no request id and get attributed to the wrong request.
try {
  const Layer = require("express/lib/router/layer");
  const origHandle = Layer.prototype.handle_request;
  Layer.prototype.handle_request = function (req, res, next) {
    const rid = req && req.headers ? req.headers["x-gt-request-id"] : "";
    if (rid) {
      // run() propagates into resources created inside the handler (promises
      // included); enterWith() did not.
      return store.run(rid, () => origHandle.call(this, req, res, next));
    }
    return origHandle.call(this, req, res, next);
  };
} catch (err) {
  console.error("[gt] express layer hook failed: " + err.message);
}

// --- tag each SQL statement on its own connection ---
// mysql2 queues commands per connection, so the SET lands before the real query.
function instrument(mysql2) {
  const Connection = mysql2.Connection || (mysql2.lib && mysql2.lib.Connection);
  if (!Connection || !Connection.prototype) {
    return false;
  }
  const origQuery = Connection.prototype.query;
  if (!origQuery || origQuery.__gtPatched) {
    return true;
  }

  const patched = function (sql, ...rest) {
    const rid = store.getStore();
    const text = typeof sql === "string" ? sql : sql && sql.sql;
    if (rid && text && !/^\s*set\s+@gt_req/i.test(text)) {
      const safe = String(rid).replace(/[^A-Za-z0-9._-]/g, "");
      // Fire-and-forget marker on the same connection; ordering is guaranteed
      // by the connection's command queue.
      origQuery.call(this, "SET @gt_req='" + safe + "'", function () {});
    }
    return origQuery.call(this, sql, ...rest);
  };
  patched.__gtPatched = true;
  Connection.prototype.query = patched;
  return true;
}

let instrumented = false;
try {
  instrumented = instrument(require("mysql2"));
} catch (err) {
  console.error("[gt] mysql2 not loaded yet: " + err.message);
}
if (!instrumented) {
  // Sequelize lazily requires its driver; hook module loading as a fallback.
  const Module = require("module");
  const origLoad = Module._load;
  Module._load = function (request) {
    const result = origLoad.apply(this, arguments);
    if (request === "mysql2" || request === "mysql2/promise") {
      try {
        instrument(result);
      } catch (err) {
        console.error("[gt] instrument failed: " + err.message);
      }
    }
    return result;
  };
}

module.exports = { store };
