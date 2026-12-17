// ============================================================================
// DVNA 原生依赖垫片生成脚本（在 WSL 运行目录执行 node gt-shims.js）
// ----------------------------------------------------------------------------
// 背景：DVNA 依赖的 bcrypt 1.x 与 libxmljs 0.19 都需要 node-gyp 编译原生模块，
// 在当前环境无法/不便编译。本脚本在运行目录的 node_modules 下生成兼容包：
//   - node_modules/bcrypt/index.js 直接转发到纯 JS 的 bcryptjs（API 兼容 DVNA 用法）；
//   - node_modules/libxmljs 提供最小桩实现，使应用能正常启动并加载路由；
//     该桩只满足启动需求，XXE 课程功能被禁用（抛出明确错误），不属于本项目 SQLi 范围。
//
// 执行方式：setup-dvna-native.sh 会运行 `node gt-shims.js`；需能读写运行目录的
// node_modules，并已安装 bcryptjs。脚本幂等，可重复运行覆盖生成文件。
// 副作用：创建/覆盖上述两个目录中的已生成文件；不修改应用源码。
// ============================================================================
"use strict";

// 仅使用 Node 核心模块读写文件系统与拼接路径。
const fs = require("fs");
const path = require("path");

// 生成 bcrypt 兼容包：创建 node_modules/bcrypt，写入转发到 bcryptjs 的入口与 package.json。
const bcryptDir = path.join(__dirname, "node_modules", "bcrypt");
fs.mkdirSync(bcryptDir, { recursive: true });
fs.writeFileSync(
  path.join(bcryptDir, "index.js"),
  'module.exports = require("bcryptjs");\n'
);
fs.writeFileSync(
  path.join(bcryptDir, "package.json"),
  JSON.stringify({ name: "bcrypt", version: "1.0.3", main: "index.js" }, null, 2)
);

// 生成 libxmljs 桩包：入口模块包含一个最小化 XML 解析替代实现。
// 注意：下面模板字符串即写入 node_modules/libxmljs/index.js 的最终文件内容，
// 其中的英文说明属于应用输出字符串，故保持原样不改动。
const xmlDir = path.join(__dirname, "node_modules", "libxmljs");
fs.mkdirSync(xmlDir, { recursive: true });
fs.writeFileSync(
  path.join(xmlDir, "index.js"),
  `"use strict";
// Minimal stand-in: sufficient for DVNA to boot; XXE lesson is unsupported.
function parseXml() { throw new Error("libxmljs shim: XML parsing disabled"); }
module.exports = { parseXml, parseXmlString: parseXml, libxml: { parseXml } };
`
);
fs.writeFileSync(
  path.join(xmlDir, "package.json"),
  JSON.stringify({ name: "libxmljs", version: "0.19.1", main: "index.js" }, null, 2)
);

// 输出完成提示，供安装脚本日志记录。
console.log("[gt] shims installed: bcrypt->bcryptjs, libxmljs stub");
