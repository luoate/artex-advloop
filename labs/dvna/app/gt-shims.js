// ============================================================================
// DVNA 原生依赖垫片生成脚本（应用源码目录 app/ 内的副本）
// ----------------------------------------------------------------------------
// 用途与上一级 labs/dvna/gt-shims.js 相同：无法用 node-gyp 编译 bcrypt 1.x 与
// libxmljs 0.19，因此在 node_modules 下生成兼容包。bcrypt 转发到纯 JS 的 bcryptjs；
// libxmljs 为最小桩实现（禁用 XML 解析，仅满足 DVNA 启动需要，XXE 课程不在 SQLi 范围内）。
// 运行方式：由 setup-dvna-native.sh 复制到 WSL 运行目录后执行 `node gt-shims.js`；
// 幂等覆盖生成文件，不修改应用源码。
// ============================================================================
"use strict";

// 文件系统与路径工具。
const fs = require("fs");
const path = require("path");

// 创建 node_modules/bcrypt 并写入转发到 bcryptjs 的入口和 package.json。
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

// 创建 node_modules/libxmljs 桩包；模板字符串是写入 index.js 的最终内容，
// 其中的英文注释属于应用文件内容字符串，保持原样不改动。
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

// 输出完成提示。
console.log("[gt] shims installed: bcrypt->bcryptjs, libxmljs stub");
