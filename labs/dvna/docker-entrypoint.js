"use strict";

const mysql = require("mysql2");

async function waitForDatabase() {
  for (let attempt = 1; attempt <= 60; attempt += 1) {
    const ready = await new Promise((resolve) => {
      const connection = mysql.createConnection({
        host: process.env.MYSQL_HOST,
        port: Number(process.env.MYSQL_PORT || 3306),
        user: process.env.MYSQL_USER,
        password: process.env.MYSQL_PASSWORD,
        database: process.env.MYSQL_DATABASE,
      });
      connection.connect((error) => {
        connection.destroy();
        resolve(!error);
      });
    });
    if (ready) return;
    await new Promise((resolve) => setTimeout(resolve, 2000));
  }
  throw new Error("MariaDB did not become ready within 120 seconds");
}

async function main() {
  await waitForDatabase();
  const { execFileSync } = require("child_process");
  execFileSync(process.execPath, ["/app/gt-seed.js"], { stdio: "inherit" });
  const server = require("child_process").spawn(process.execPath, ["-r", "/app/gt-prepend.js", "/app/server.js"], {
    stdio: "inherit",
    env: process.env,
  });
  for (const signal of ["SIGTERM", "SIGINT"]) {
    process.on(signal, () => server.kill(signal));
  }
  server.on("exit", (code, signal) => {
    if (signal) process.kill(process.pid, signal);
    else process.exit(code || 0);
  });
}

main().catch((error) => {
  console.error(`[dvna] startup failed: ${error.message}`);
  process.exit(1);
});
