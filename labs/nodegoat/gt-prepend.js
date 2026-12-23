// ============================================================================
// NodeGoat NoSQL 真值插桩 preload（通过 `node -r /usr/src/app/gt-prepend.js server.js` 加载）
// ----------------------------------------------------------------------------
// 用途：
//   1. 从网关转发的 X-GT-Request-ID 头取得 request_id，用 AsyncLocalStorage 在
//      请求异步调用链中传递；
//   2. 包装 mongodb 驱动的 Collection 查询方法（find/findOne/update/...），把每次
//      查询条件以 JSONL 追加到 GT_NOSQL_LOG，供 groundtruth.truth_verifiers.phase3
//      的 NosqlProvider 按 request_id 读取并比对注入的操作符/JS 谓词；
//   3. 不修改 NodeGoat 应用逻辑，仅观测。
// ============================================================================
"use strict";

const { AsyncLocalStorage } = require("async_hooks");
const fs = require("fs");
const path = require("path");

const store = new AsyncLocalStorage();
const LOG_PATH = process.env.GT_NOSQL_LOG || "/gt/nosql.jsonl";

function ensureLogDir() {
  try {
    fs.mkdirSync(path.dirname(LOG_PATH), { recursive: true });
  } catch (err) {
    // 目录创建失败时由 appendFileSync 统一报错。
  }
}

ensureLogDir();

// --- 请求上下文：http request 与 express router 层 ---
const http = require("http");
const origEmit = http.Server.prototype.emit;
http.Server.prototype.emit = function (type, req, res) {
  if (type === "request" && req && req.headers) {
    const rid = req.headers["x-gt-request-id"] || "";
    if (rid) {
      return store.run(String(rid), () => origEmit.call(this, type, req, res));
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
      return store.run(String(rid), () => origHandle.call(this, req, res, next));
    }
    return origHandle.call(this, req, res, next);
  };
} catch (err) {
  console.error("[gt] express layer hook failed: " + err.message);
}

// --- 安全序列化查询条件（保留 $ne/$where 等键与 JS 谓词字符串） ---
function serialize(value) {
  try {
    return JSON.stringify(value, function (_key, item) {
      if (typeof item === "bigint") return String(item);
      return item;
    });
  } catch (err) {
    return String(value);
  }
}

function logQuery(collection, method, args) {
  const rid = store.getStore();
  if (!rid) return;
  const query = serialize({
    collection: collection || "",
    method,
    query: args[0],
  });
  const row = JSON.stringify({
    request_id: String(rid),
    query,
    timestamp: new Date().toISOString(),
  });
  try {
    fs.appendFileSync(LOG_PATH, row + "\n");
  } catch (err) {
    console.error("[gt] nosql log write failed: " + err.message);
  }
}

const QUERY_METHODS = [
  "find", "findOne", "findAndModify", "findOneAndUpdate", "findOneAndDelete",
  "update", "updateOne", "updateMany", "insert", "insertOne", "insertMany",
  "remove", "deleteOne", "deleteMany",
];

let instrumented = false;
try {
  const mongodb = require("mongodb");
  const Collection = mongodb.Collection;
  if (Collection && Collection.prototype) {
    for (const method of QUERY_METHODS) {
      const orig = Collection.prototype[method];
      if (typeof orig !== "function" || orig.__gtPatched) continue;
      const patched = function (...args) {
        try {
          logQuery(this && (this.collectionName || this.name), method, args);
        } catch (err) {
          // 观测失败不影响应用。
        }
        return orig.apply(this, args);
      };
      patched.__gtPatched = true;
      Collection.prototype[method] = patched;
    }
    instrumented = true;
  }
} catch (err) {
  console.error("[gt] mongodb hook failed: " + err.message);
}

if (!instrumented) {
  console.error("[gt] mongodb collection methods were not instrumented");
}

module.exports = { store, LOG_PATH };
