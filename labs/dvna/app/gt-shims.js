// Shims for DVNA's native dependencies, which cannot be compiled here.
// - bcrypt 1.x needs node-gyp; bcryptjs is API-compatible for DVNA's usage.
// - libxmljs 0.19 needs node-gyp too; DVNA only uses it for the XXE lesson,
//   which is out of our SQLi scope.
"use strict";

const fs = require("fs");
const path = require("path");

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

console.log("[gt] shims installed: bcrypt->bcryptjs, libxmljs stub");
