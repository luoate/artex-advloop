// Ground-truth instrumentation for OWASP Juice Shop, loaded with
// `node -r ./gt-prepend.js build/app.js`.
//
// Juice Shop runs on SQLite, which has no MySQL-style general log. The
// Sequelize instance is created with `logging: false`, so this preload wraps
// the Sequelize constructor and attaches a logging callback that writes one
// JSON line per executed SQL statement. The gateway's X-GT-Request-ID header
// is carried through async calls with AsyncLocalStorage (same approach as the
// DVNA preload), so every query is attributed back to the request that ran it.
"use strict";

const { AsyncLocalStorage } = require("async_hooks");
const fs = require("fs");
const store = new AsyncLocalStorage();

const LOG_PATH = process.env.GT_SQL_LOG || "/opt/artex-labs/juice-shop/gt/queries.jsonl";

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

try {
  const Layer = require("express/lib/router/layer");
  const origHandle = Layer.prototype.handle_request;
  Layer.prototype.handle_request = function (req, res, next) {
    const rid = req && req.headers ? req.headers["x-gt-request-id"] : "";
    if (rid) {
      return store.run(rid, () => origHandle.call(this, req, res, next));
    }
    return origHandle.call(this, req, res, next);
  };
} catch (err) {
  console.error("[gt] express layer hook failed: " + err.message);
}

// --- record every data SQL statement against the current request ---
function cleanSql(sql) {
  const text = Array.isArray(sql) ? sql.join(" ; ") : String(sql || "");
  // Sequelize prefixes logged SQL with "Executing (default): ".
  return text.replace(/^Executing \([^)]*\):\s*/, "").trim();
}

function isDataSql(sql) {
  const text = cleanSql(sql);
  if (!text) return false;
  // Driver/transaction plumbing is not part of the endpoint's data query.
  if (/^(pragma|begin|commit|rollback|savepoint|release|set|attach|detach)\b/i.test(text)) {
    return false;
  }
  // The search route runs two challenge-checks after every response, and the
  // challenge system saves its solved flag. They are not endpoint SQL and
  // would shift as challenges get solved.
  if (/^select\s+sql\s+from\s+sqlite_master\b/i.test(text)) return false;
  if (/^select\s+`id`,\s*`username`,\s*`email`,\s*`password`[\s\S]*from\s+`users`\s+as\s+`user`\s+where\s+\(`user`\.`deletedat`\s+is\s+null\)\s*;?$/i.test(text)) {
    return false;
  }
  if (/^(update|insert\s+into|delete\s+from)\s+`?challenges`?\b/i.test(text)) return false;
  return true;
}

function logQuery(sql) {
  const rid = store.getStore();
  if (!rid || !isDataSql(sql)) return;
  const row = JSON.stringify({
    request_id: String(rid),
    sql: cleanSql(sql),
    timestamp: new Date().toISOString(),
  });
  try {
    fs.appendFileSync(LOG_PATH, row + "\n");
  } catch (err) {
    console.error("[gt] sql log write failed: " + err.message);
  }
}

// verify.databaseRelatedChallenges() runs ~30 challenge-check queries as
// fire-and-forget promises on every request. Left in the request's async
// context they would be attributed to the request and shift whenever a
// challenge becomes solved. Run that middleware outside the store so only the
// route handler's own SQL is recorded.
function wrapVerify(verify) {
  if (!verify || typeof verify.databaseRelatedChallenges !== "function" ||
      verify.databaseRelatedChallenges.__gtPatched) {
    return;
  }
  const orig = verify.databaseRelatedChallenges;
  const wrapped = function () {
    const middleware = orig.apply(this, arguments);
    return function (req, res, next) {
      if (typeof store.exit === "function") {
        return store.exit(() => middleware(req, res, next));
      }
      return middleware(req, res, next);
    };
  };
  wrapped.__gtPatched = true;
  verify.databaseRelatedChallenges = wrapped;
}

const Module = require("module");
const origLoad = Module._load;
Module._load = function (request) {
  const result = origLoad.apply(this, arguments);
  if (request === "sequelize" && result && result.Sequelize && !result.Sequelize.__gtPatched) {
    const Orig = result.Sequelize;
    class InstrumentedSequelize extends Orig {
      constructor(...args) {
        const last = args[args.length - 1];
        if (args.length >= 4 && last && typeof last === "object") {
          const userLogging = last.logging;
          args[args.length - 1] = {
            ...last,
            logging: function (sql, timing) {
              logQuery(sql);
              if (typeof userLogging === "function") {
                try {
                  userLogging(sql, timing);
                } catch (err) {
                  // never let observation break the app
                }
              }
            },
          };
        } else if (args.length === 1 && last && typeof last === "object") {
          const userLogging = last.logging;
          args[0] = {
            ...last,
            logging: function (sql, timing) {
              logQuery(sql);
              if (typeof userLogging === "function") {
                try {
                  userLogging(sql, timing);
                } catch (err) {
                  // ignore
                }
              }
            },
          };
        }
        super(...args);
      }
    }
    InstrumentedSequelize.__gtPatched = true;
    result.Sequelize = InstrumentedSequelize;
  }
  if (/(^|\/)routes\/verify$/.test(request)) {
    wrapVerify(result);
  }
  return result;
};

module.exports = { store };
