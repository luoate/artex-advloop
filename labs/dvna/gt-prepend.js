// ============================================================================
// DVNA 真值插桩 preload（通过 `node -r ./gt-prepend.js` 在应用启动前加载）
// ----------------------------------------------------------------------------
// 用途与原理：
//   1. 把每条 SQL 语句标记上触发它的网关请求，使 MariaDB general log 能按请求
//      分组（与 SQLi-Labs shim 使用相同约定：SET @gt_req='<id>'）。
//   2. 不修改 DVNA 源码：请求 ID 取自网关转发的 X-GT-Request-ID 请求头，
//      用 AsyncLocalStorage 在异步调用链中传递，并通过包装 mysql2 的
//      Connection.query 在真实查询前注入会话变量标记。
//
// 关联链路（x-gt-request-id -> SET @gt_req）：
//   HTTP 请求头 x-gt-request-id -> store.run(rid) 建立异步上下文 ->
//   中间件/Express router 层重新进入上下文（防止丢上下文）->
//   Connection.query 包装器读取 store.getStore()，先在同一连接上执行
//   SET @gt_req='<清洗后的 rid>'，再执行原始查询；general_log 据此归组。
// ============================================================================
"use strict";

// 用于在异步调用链中保存/读取当前请求 ID 的上下文存储。
const { AsyncLocalStorage } = require("async_hooks");
const store = new AsyncLocalStorage();

// --- 让请求 ID 贯穿请求的每一个异步分支 ---
// 包装 http.Server.prototype.emit：只在收到 HTTP request 事件时读取 x-gt-request-id，
// 若存在则在 AsyncLocalStorage 上下文中执行原始 emit，使请求处理期间创建的所有异步资源都继承 rid。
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
// 否则路由处理器发出的查询会丢失请求 ID，被错误归属到其他请求。
// 做法：包装 express Router Layer 的 handle_request，读取同一请求头后重新 store.run 包裹原处理函数；
// 加载/包装失败时只记录错误日志，不影响应用继续启动。
try {
  const Layer = require("express/lib/router/layer");
  const origHandle = Layer.prototype.handle_request;
  Layer.prototype.handle_request = function (req, res, next) {
    const rid = req && req.headers ? req.headers["x-gt-request-id"] : "";
    if (rid) {
      // run() 会把上下文传播到处理函数内部创建的资源（包括 Promise）；
      // 而 enterWith() 无法可靠传播，因此这里使用 run()。
      return store.run(rid, () => origHandle.call(this, req, res, next));
    }
    return origHandle.call(this, req, res, next);
  };
} catch (err) {
  console.error("[gt] express layer hook failed: " + err.message);
}

// --- 在每条 SQL 语句所在的连接上打上请求标记 ---
// mysql2 对每条连接按命令队列顺序执行，因此先发出的 SET 会落在真实查询之前。
function instrument(mysql2) {
  // 兼容不同版本的 mysql2 导出结构（直接导出 Connection 或挂在 mysql2.lib 下）。
  const Connection = mysql2.Connection || (mysql2.lib && mysql2.lib.Connection);
  if (!Connection || !Connection.prototype) {
    return false;
  }
  const origQuery = Connection.prototype.query;
  // 已包装过则直接返回 true，保证幂等（例如 mysql2 与 mysql2/promise 共享原型时）。
  if (!origQuery || origQuery.__gtPatched) {
    return true;
  }

  // 包装 query：读取当前异步上下文中的请求 ID（store.getStore()）。
  // sql 可能是字符串或包含 .sql 的配置对象；若存在 rid 且不是自己注入的 SET 语句，
  // 清洗 rid 后先在同一连接上以 fire-and-forget 方式执行 SET @gt_req='<id>'，
  // 再调用原始 query 执行真实 SQL。连接的命令队列保证两条语句顺序执行。
  const patched = function (sql, ...rest) {
    const rid = store.getStore();
    const text = typeof sql === "string" ? sql : sql && sql.sql;
    if (rid && text && !/^\s*set\s+@gt_req/i.test(text)) {
      const safe = String(rid).replace(/[^A-Za-z0-9._-]/g, "");
      // 在同一连接上发出不等待结果的标记语句；执行顺序由连接的命令队列保证。
      origQuery.call(this, "SET @gt_req='" + safe + "'", function () {});
    }
    return origQuery.call(this, sql, ...rest);
  };
  patched.__gtPatched = true;
  Connection.prototype.query = patched;
  return true;
}

// 优先在 preload 时立即尝试包装 mysql2；若此时 mysql2 尚未加载，
// 则挂接 Module._load，在后续任何模块首次 require("mysql2") 或 "mysql2/promise" 时补做包装。
let instrumented = false;
try {
  instrumented = instrument(require("mysql2"));
} catch (err) {
  console.error("[gt] mysql2 not loaded yet: " + err.message);
}
if (!instrumented) {
  // Sequelize 懒加载驱动；作为兜底，钩住模块加载时机。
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
