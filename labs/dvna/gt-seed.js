// ============================================================================
// DVNA 种子账号脚本（为需要认证的 SQL 注入端点准备登录账号）
// ----------------------------------------------------------------------------
// 用途：
//   连接 DVNA 配置的数据库（由 setup-dvna-native.sh 导出的 MYSQL_* 环境变量指定），
//   调用 Sequelize authenticate() 验证连接并 sync() 创建/同步模型表，
//   然后创建或更新一个管理员账号：admin@example.com / admin123（role=admin）。
//   bcrypt 哈希使用 bcryptjs 生成（成本因子 10），已存在同 login 账号时更新密码与角色。
//
// 运行方式：
//   必须从 labs/dvna/app（或同步后的运行目录）执行，使相对 require("./models") 指向 DVNA 模型；
//   通常由 scripts/setup-dvna-native.sh 在启动前调用。
//
// 副作用：在 DVNA 数据库中写入/更新 users 表的一条管理员记录；
// 成功打印 [seed] 日志并关闭连接；失败打印错误并以退出码 1 结束。
// ============================================================================
"use strict";

// 使用纯 JS 的 bcryptjs（避免原生 bcrypt 编译问题）和 DVNA 的 Sequelize 模型。
const bcrypt = require("bcryptjs");
const db = require("./models");

// 需要预置的账号列表：管理员账号用于登录并访问受认证保护的 SQLi 端点。
const USERS = [
  { name: "Admin", login: "admin@example.com", email: "admin@example.com", password: "admin123", role: "admin" },
];

async function main() {
  // 先验证数据库可用，再同步模型表结构（不存在则创建，已存在则保持）。
  await db.sequelize.authenticate();
  await db.sequelize.sync();
  for (const user of USERS) {
    // 每次重新哈希密码（bcrypt 10 轮），确保与当前实现的哈希格式兼容。
    const hash = bcrypt.hashSync(user.password, 10);
    // 按 login 查找；不存在则用 defaults 创建，存在则得到 [record, false]。
    const [record, created] = await db.User.findOrCreate({
      where: { login: user.login },
      defaults: {
        name: user.name,
        email: user.email,
        password: hash,
        role: user.role,
      },
    });
    // 已存在账号时强制刷新密码哈希与角色，确保 demo 凭据始终可用。
    if (!created) {
      await record.update({ password: hash, role: user.role });
    }
    console.log(`[seed] user ${user.login} ${created ? "created" : "updated"}`);
  }
  // 关闭 Sequelize 连接，避免脚本进程悬挂。
  await db.sequelize.close();
}

// 顶层错误处理：输出失败原因并以非零退出码结束，让安装脚本感知种子失败。
main().catch((err) => {
  console.error("[seed] failed:", err.message);
  process.exit(1);
});
