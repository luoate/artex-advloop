// ============================================================================
// DVNA 种子账号脚本（应用源码目录内的副本，内容与 labs/dvna/gt-seed.js 一致）
// ----------------------------------------------------------------------------
// 用途：为需要认证的 SQL 注入端点创建/更新管理员账号 admin@example.com / admin123。
// 运行方式：从 labs/dvna/app（或同步后的运行目录）执行，以便 require("./models")
// 解析到 DVNA 的 Sequelize 模型；脚本连接 MYSQL_* 环境变量指定的数据库，
// 调用 authenticate()/sync() 后按 login 查找或创建用户，并用 bcryptjs 成本 10 重新哈希密码。
// 副作用：写入/更新 users 表；成功打印 [seed] 日志，失败打印错误并以退出码 1 结束。
// ============================================================================
"use strict";

// 纯 JS 的 bcrypt 实现与 DVNA 数据模型。
const bcrypt = require("bcryptjs");
const db = require("./models");

// 预置账号列表（管理员凭据用于认证后的 SQLi 请求）。
const USERS = [
  { name: "Admin", login: "admin@example.com", email: "admin@example.com", password: "admin123", role: "admin" },
];

async function main() {
  // 验证数据库连接并同步表结构。
  await db.sequelize.authenticate();
  await db.sequelize.sync();
  for (const user of USERS) {
    // 生成 bcrypt 哈希（成本因子 10）。
    const hash = bcrypt.hashSync(user.password, 10);
    // 按 login 查找，不存在则创建；已存在则返回现有记录。
    const [record, created] = await db.User.findOrCreate({
      where: { login: user.login },
      defaults: {
        name: user.name,
        email: user.email,
        password: hash,
        role: user.role,
      },
    });
    // 已有账号时刷新密码与角色，保证演示凭据始终有效。
    if (!created) {
      await record.update({ password: hash, role: user.role });
    }
    console.log(`[seed] user ${user.login} ${created ? "created" : "updated"}`);
  }
  // 关闭数据库连接池。
  await db.sequelize.close();
}

// 失败时输出原因并以退出码 1 结束。
main().catch((err) => {
  console.error("[seed] failed:", err.message);
  process.exit(1);
});
