// ============================================================================
// DVNA 真值插桩 preload（通过 `node -r ./gt-prepend.js` 在应用启动前加载）
// ----------------------------------------------------------------------------
// 用途与原理：
//   1. 把每条 SQL 语句标记上触发它的网关请求，使 MariaDB general log 能按请求
//      分组（与 SQLi-Labs shim 使用相同约定：SET @gt_req='<id>'）。
//   2. 不修改 DVNA 源码：请求 ID 取自网关转发的 X-GT-Request-ID 请求头，
//      用 AsyncLocalStorage 在异步调用链中传递。
//   3. Sequelize 4 使用 Bluebird 并经由连接池异步获取连接，单纯在 mysql2 查询
//      时读取 AsyncLocalStorage 可能拿到旧请求上下文。因此在 Sequelize.query
//      入口把 request_id 写入本次查询 options，并在 MySQL Query.run 执行同步
//      调用 connection.query/execute 时取出，保证每条 SQL 都用调用方请求标记。
//   4. Bluebird 的 then 回调也显式恢复注册时的上下文，避免应用 .then 中继续
//      发起的查询丢上下文或落到上一个请求的 @gt_req 上。
// ============================================================================
"use strict";

const { AsyncLocalStorage } = require("async_hooks");
const store = new AsyncLocalStorage();
// 当前正在同步执行的 Sequelize Query.run 携带的请求 id。
// undefined 表示不在 Query.run 内（可回退到 AsyncLocalStorage）；
// 空字符串表示 Query.run 明确没有归属请求，此时不能再回退到可能过期的上下文。
let currentQueryRid;

function safeRid(value) {
  return String(value || "").replace(/[^A-Za-z0-9._-]/g, "");
}

// --- 让请求 ID 贯穿请求的每一个异步分支 ---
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

// AsyncLocalStorage 并不能穿越 express/passport 中间件链的每一次跳转
// （会话反序列化与 Bluebird 调度会打断上下文），因此需要在每个 router 层重新进入上下文。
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

// --- Bluebird then 回调恢复注册时的请求上下文 ---
function instrumentBluebird(Bluebird) {
  const proto = Bluebird && Bluebird.prototype;
  if (!proto || typeof proto.then !== "function" || proto.then.__gtPatched) {
    return true;
  }
  const origThen = proto.then;
  const wrap = (fn, rid) => {
    if (typeof fn !== "function" || !rid) return fn;
    return function wrapped() {
      return store.run(rid, () => fn.apply(this, arguments));
    };
  };
  const patched = function (onFulfilled, onRejected) {
    const rid = store.getStore();
    if (!rid) return origThen.call(this, onFulfilled, onRejected);
    return origThen.call(this, wrap(onFulfilled, rid), wrap(onRejected, rid));
  };
  patched.__gtPatched = true;
  proto.then = patched;
  // Sequelize 使用 bluebird.getNewLibraryCopy() 得到独立原型，必须把副本也一起补丁，
  // 否则其 .then 回调会沿用连接 I/O 的旧请求上下文，导致 SQL 标记串到前一个请求。
  if (typeof Bluebird.getNewLibraryCopy === "function" && !Bluebird.getNewLibraryCopy.__gtPatched) {
    const origGetNewLibraryCopy = Bluebird.getNewLibraryCopy;
    const getNewLibraryCopy = function () {
      const copy = origGetNewLibraryCopy.apply(this, arguments);
      try {
        instrumentBluebird(copy);
      } catch (err) {
        console.error("[gt] bluebird copy hook failed: " + err.message);
      }
      return copy;
    };
    getNewLibraryCopy.__gtPatched = true;
    Bluebird.getNewLibraryCopy = getNewLibraryCopy;
  }
  return true;
}

// --- 在 Sequelize 查询入口记录 request_id，并贯穿到实际连接调用 ---
function instrumentSequelize(Sequelize) {
  const proto = Sequelize && Sequelize.prototype;
  if (!proto || typeof proto.query !== "function" || proto.query.__gtPatched) {
    return !!proto;
  }
  const origQuery = proto.query;
  const patched = function (sql, options) {
    const rid = store.getStore();
    if (rid && options && typeof options === "object") {
      options = Object.assign({}, options, { __gtRid: rid });
    } else if (rid && (options === undefined || options === null)) {
      options = { __gtRid: rid };
    }
    return origQuery.call(this, sql, options);
  };
  patched.__gtPatched = true;
  proto.query = patched;
  return true;
}

function instrumentQueryClass(Query) {
  const proto = Query && Query.prototype;
  if (!proto || typeof proto.run !== "function" || proto.run.__gtPatched) {
    return !!proto;
  }
  const origRun = proto.run;
  const patched = function (sql, parameters) {
    const prev = currentQueryRid;
    currentQueryRid = (this.options && this.options.__gtRid) || store.getStore() || "";
    try {
      return origRun.call(this, sql, parameters);
    } finally {
      currentQueryRid = prev;
    }
  };
  patched.__gtPatched = true;
  proto.run = patched;
  return true;
}

// --- 在每条 SQL 语句所在的连接上打上请求标记 ---
// mysql2 对每条连接按命令队列顺序执行；标记 SET 与真实查询同步入队，保证顺序。
function instrument(mysql2) {
  const Connection = mysql2.Connection || (mysql2.lib && mysql2.lib.Connection);
  if (!Connection || !Connection.prototype) {
    return false;
  }
  const origQuery = Connection.prototype.query;
  const origExecute = Connection.prototype.execute;
  if (!origQuery || origQuery.__gtPatched) {
    return true;
  }

  function emitMarker(connection, sql) {
    const text = typeof sql === "string" ? sql : sql && sql.sql;
    if (!text || /^\s*set\s+@gt_req/i.test(text)) return;
    const rid = currentQueryRid !== undefined ? currentQueryRid : (store.getStore() || "");
    const safe = safeRid(rid);
    // 没有归属请求时也清空会话变量，避免连接复用后把 SQL 误归到上一个请求。
    origQuery.call(connection, "SET @gt_req='" + safe + "'", function () {});
  }

  const patchedQuery = function (sql, ...rest) {
    emitMarker(this, sql);
    return origQuery.call(this, sql, ...rest);
  };
  patchedQuery.__gtPatched = true;
  Connection.prototype.query = patchedQuery;

  if (typeof origExecute === "function" && !origExecute.__gtPatched) {
    const patchedExecute = function (sql, ...rest) {
      emitMarker(this, sql);
      return origExecute.call(this, sql, ...rest);
    };
    patchedExecute.__gtPatched = true;
    Connection.prototype.execute = patchedExecute;
  }
  return true;
}

let instrumented = false;
try {
  instrumented = instrument(require("mysql2"));
} catch (err) {
  console.error("[gt] mysql2 not loaded yet: " + err.message);
}

try {
  instrumentBluebird(require("bluebird"));
} catch (err) {
  // Bluebird 不存在时仍由 other hooks 尽力工作。
}
try {
  instrumentSequelize(require("sequelize"));
} catch (err) {
  console.error("[gt] sequelize hook failed: " + err.message);
}
try {
  instrumentQueryClass(require("sequelize/lib/dialects/mysql/query"));
} catch (err) {
  console.error("[gt] sequelize mysql query hook failed: " + err.message);
}

if (!instrumented) {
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

// 导出 store，便于调试或其他模块在同一异步上下文中读取请求 ID。
module.exports = { store };
