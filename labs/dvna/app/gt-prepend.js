// ============================================================================
// DVNA 真值插桩 preload（简化版，位于应用源码目录 app/）
// ----------------------------------------------------------------------------
// 用途：通过 `node -r ./gt-prepend.js` 加载，把网关请求头 X-GT-Request-ID
// 用 AsyncLocalStorage 贯穿异步调用，并在每次 mysql2 查询前执行
// SET @gt_req='<id>'，让 MariaDB general log 能将 SQL 归属到网关请求。
// 说明：本文件是 labs/dvna/gt-prepend.js 的精简版本，不包含 express router 层的
// 上下文重入钩子；运行时脚本 setup-dvna-native.sh 会把上一级的完整版复制到运行目录，
// 此处保留用于源码目录内的版本同步与归档。
// ============================================================================
"use strict";

// 异步上下文存储：保存当前 HTTP 请求的网关请求 ID。
const { AsyncLocalStorage } = require("async_hooks");
const store = new AsyncLocalStorage();

// --- 让请求 ID 贯穿请求的每个异步分支 ---
// 包装 http.Server.emit，在 request 事件时读取 x-gt-request-id 并进入 store.run 上下文。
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

// --- 在每条 SQL 语句所在的连接上打标记 ---
// mysql2 按连接排队执行命令，因此先发出的 SET 会排在真实查询之前。
function instrument(mysql2) {
  const Connection = mysql2.Connection || (mysql2.lib && mysql2.lib.Connection);
  if (!Connection || !Connection.prototype) {
    return false;
  }
  const origQuery = Connection.prototype.query;
  if (!origQuery || origQuery.__gtPatched) {
    return true;
  }

  // 包装 query：有请求上下文且不是 SET 自身时，清洗 rid 后在真实查询前
  // 以 fire-and-forget 方式注入 SET @gt_req='<id>'。
  const patched = function (sql, ...rest) {
    const rid = store.getStore();
    const text = typeof sql === "string" ? sql : sql && sql.sql;
    if (rid && text && !/^\s*set\s+@gt_req/i.test(text)) {
      const safe = String(rid).replace(/[^A-Za-z0-9._-]/g, "");
      // 在同一连接上发出不等待结果的标记；顺序由连接的命令队列保证。
      origQuery.call(this, "SET @gt_req='" + safe + "'", function () {});
    }
    return origQuery.call(this, sql, ...rest);
  };
  patched.__gtPatched = true;
  Connection.prototype.query = patched;
  return true;
}

// 立即尝试包装 mysql2；若模块尚未加载，则钩住 Module._load 在加载时补做。
let instrumented = false;
try {
  instrumented = instrument(require("mysql2"));
} catch (err) {
  console.error("[gt] mysql2 not loaded yet: " + err.message);
}
if (!instrumented) {
  // Sequelize 懒加载驱动；作为兜底钩住模块加载时机。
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
