// Seeds the account DVNA needs for its authenticated SQLi endpoints.
// Run from labs/dvna/app so the relative requires resolve against DVNA.
"use strict";

const bcrypt = require("bcryptjs");
const db = require("./models");

const USERS = [
  { name: "Admin", login: "admin@example.com", email: "admin@example.com", password: "admin123", role: "admin" },
];

async function main() {
  await db.sequelize.authenticate();
  await db.sequelize.sync();
  for (const user of USERS) {
    const hash = bcrypt.hashSync(user.password, 10);
    const [record, created] = await db.User.findOrCreate({
      where: { login: user.login },
      defaults: {
        name: user.name,
        email: user.email,
        password: hash,
        role: user.role,
      },
    });
    if (!created) {
      await record.update({ password: hash, role: user.role });
    }
    console.log(`[seed] user ${user.login} ${created ? "created" : "updated"}`);
  }
  await db.sequelize.close();
}

main().catch((err) => {
  console.error("[seed] failed:", err.message);
  process.exit(1);
});
