// ============================================================================
// OWASP Juice Shop 真值插桩 preload（通过 `node -r ./gt-prepend.js build/app.js` 加载）
// ----------------------------------------------------------------------------
// 背景：Juice Shop 使用 SQLite，没有 MySQL 风格 general log；且应用创建 Sequelize
// 实例时设置 logging: false。本 preload 包装 Sequelize 构造函数，为其注入 logging
// 回调，每执行一条数据 SQL 就向 GT_SQL_LOG 追加一行 JSON（request_id / sql / timestamp）。
//
// 请求关联（x-gt-request-id）：
//   - 网关转发请求时附带 X-GT-Request-ID；包装 http.Server.emit 读取该头并用
//     AsyncLocalStorage 保存请求 ID，使其沿异步调用链传播（与 DVNA preload 思路一致）；
//   - logging 回调通过 store.getStore() 取得当前请求 ID，从而把每条 SQL 归属到发起请求；
//   - 过滤驱动/事务语句、SQLite 元数据查询及挑战系统自身的查询，仅记录端点业务 SQL，
//     避免挑战状态变化导致真值集合漂移。
//
// 依赖环境变量：GT_SQL_LOG（默认 /opt/artex-labs/juice-shop/gt/queries.jsonl）。
// 副作用：向日志文件同步追加 JSONL；写日志失败只打印错误，不影响应用处理请求。
// ============================================================================
"use strict";

// AsyncLocalStorage 保存当前请求 ID；fs 用于追加写 JSONL 日志。
const { AsyncLocalStorage } = require("async_hooks");
const fs = require("fs");
const store = new AsyncLocalStorage();

// SQL 真值日志路径：优先读取环境变量 GT_SQL_LOG，否则使用默认运行目录路径。
const LOG_PATH = process.env.GT_SQL_LOG || "/opt/artex-labs/juice-shop/gt/queries.jsonl";

// --- 让请求 ID 贯穿请求的每个异步分支 ---
// 包装 http.Server.prototype.emit：在 request 事件中读取 x-gt-request-id，
// 存在则在 store.run(rid) 上下文中调用原始 emit，使后续异步操作继承该上下文。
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

// 在 Express router 层重新进入请求上下文，弥补 AsyncLocalStorage 在部分中间件
// （会话解析、Bluebird 调度等）跳转后丢失上下文的问题；失败只记录日志。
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

// --- 将每条数据 SQL 语句记录到当前请求名下 ---
// 规范化 SQL 文本：若 Sequelize 传入数组则用 " ; " 拼接，转为字符串；
// 去掉 Sequelize 前缀 "Executing (default): " 并去除首尾空白。
function cleanSql(sql) {
  const text = Array.isArray(sql) ? sql.join(" ; ") : String(sql || "");
  // Sequelize 会在记录的 SQL 前加上 "Executing (default): " 前缀。
  return text.replace(/^Executing \([^)]*\):\s*/, "").trim();
}

// 判断一条 SQL 是否属于端点业务数据查询：
// - 空语句不算；
// - 过滤 PRAGMA、事务控制(BEGIN/COMMIT/ROLLBACK/SAVEPOINT/RELEASE)、SET、ATTACH/DETACH 等驱动/事务管道语句；
// - 过滤 SQLite 元数据查询（select sql from sqlite_master）；
// - 过滤 Juice Shop 挑战系统对 users 表的查询及对 challenges 表的增删改，
//   这些查询不是端点自身 SQL，且会随挑战完成状态变化，不能计入真值。
function isDataSql(sql) {
  const text = cleanSql(sql);
  if (!text) return false;
  // 驱动/事务管道不属于端点的数据查询。
  if (/^(pragma|begin|commit|rollback|savepoint|release|set|attach|detach)\b/i.test(text)) {
    return false;
  }
  // 搜索路由在每次响应后都会运行两项挑战检查，且挑战系统会保存已解决标记。
  // 它们不属于端点 SQL，且会随着挑战被解决而变化。
  if (/^select\s+sql\s+from\s+sqlite_master\b/i.test(text)) return false;
  if (/^select\s+`id`,\s*`username`,\s*`email`,\s*`password`[\s\S]*from\s+`users`\s+as\s+`user`\s+where\s+\(`user`\.`deletedat`\s+is\s+null\)\s*;?$/i.test(text)) {
    return false;
  }
  if (/^(update|insert\s+into|delete\s+from)\s+`?challenges`?\b/i.test(text)) return false;
  return true;
}

// 记录一条 SQL：仅当存在当前请求 ID 且属于数据 SQL 时才写；
// 构造包含 request_id、sql（已清洗）与 ISO 时间戳的 JSON 行，同步追加到 LOG_PATH。
// 写入失败（如权限/磁盘问题）只向 stderr 打印，不中断应用。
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

// verify.databaseRelatedChallenges() 在每个请求上以 fire-and-forget Promise 方式
// 运行约 30 条挑战检查查询。若留在请求的异步上下文中，它们会被归属到该请求，
// 并随挑战是否已解决而变化。把这个中间件放到 store 之外执行，只记录路由处理器自己的 SQL。
// 实现：包装 databaseRelatedChallenges，返回的中间件用 store.exit() 暂时退出上下文再调用原始中间件。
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

// 钩住 CommonJS 模块加载：拦截 sequelize 模块，把导出的 Sequelize 构造函数替换为
// 继承自原类的 InstrumentedSequelize，在构造实例时注入自定义 logging 回调：
// - 支持两种常见构造签名：new Sequelize(db, user, pass, options)（4 参数及以上）
//   与 new Sequelize({ ...options })（1 个对象参数）；
// - 新 logging 先调用 logQuery(sql) 记录真值，再尝试调用用户原有 logging 回调；
//   记录过程异常被捕获，确保“观测”绝不破坏应用；
// - 同时拦截 routes/verify 模块，调用 wrapVerify 屏蔽挑战检查查询。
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
                  // 绝不让观测逻辑影响应用正常运行。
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
                  // 忽略原有 logging 回调抛出的异常。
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

// 导出 store 供调试使用。
module.exports = { store };
