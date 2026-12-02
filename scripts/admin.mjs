#!/usr/bin/env node
// Account maintenance from the command line.
//
//   npm run admin -- list
//   npm run admin -- reset-password <username>
//
// reset-password sets a random temporary password, signs the user out everywhere and
// makes them choose a new one at their next sign-in. Their encryption keys are still
// wrapped under the OLD password (the server never had it): after the reset the app
// asks for the old password to recover them, or offers to start over with new keys.
//
// Works on the same database as the app (DATABASE_PATH, default data/messenger.db).
import Database from "better-sqlite3";
import { randomBytes, scryptSync } from "node:crypto";
import path from "node:path";

const DB_PATH = process.env.DATABASE_PATH ?? path.join(process.cwd(), "data", "messenger.db");
const [command, username] = process.argv.slice(2);

function usage() {
  console.error("usage: npm run admin -- list\n       npm run admin -- reset-password <username>");
  process.exit(1);
}

let db;
try {
  db = new Database(DB_PATH, { fileMustExist: true });
} catch {
  console.error(`No database at ${DB_PATH}. Start the app once (npm run dev) so it gets created.`);
  process.exit(1);
}

// same format and cost as lib/server/auth.ts
function hashPassword(password) {
  const logN = 15, r = 8, p = 1;
  const salt = randomBytes(16);
  const key = scryptSync(password, salt, 64, { N: 2 ** logN, r, p, maxmem: 256 * 2 ** logN * r });
  return `scrypt$${logN}$${r}$${p}$${salt.toString("base64")}$${key.toString("base64")}`;
}

switch (command) {
  case "list": {
    const rows = db
      .prepare(
        `SELECT u.username, u.id, t.name AS team, u.must_change_password AS reset,
                EXISTS (SELECT 1 FROM e2ee_accounts a WHERE a.user_id = u.id) AS keys
           FROM users u LEFT JOIN teams t ON t.id = u.team_id ORDER BY u.created_at`
      )
      .all();
    if (!rows.length) console.log("No accounts yet.");
    for (const r of rows) {
      const notes = [r.team && `team: ${r.team}`, r.keys ? "encryption set up" : "no keys yet", r.reset && "password reset pending"].filter(Boolean);
      console.log(`${r.username.padEnd(20)} ${r.id}  ${notes.join(", ")}`);
    }
    break;
  }
  case "reset-password": {
    if (!username) usage();
    const user = db.prepare("SELECT id, username FROM users WHERE username = ? COLLATE NOCASE").get(username);
    if (!user) {
      console.error(`No user named "${username}".`);
      process.exit(1);
    }
    const temporary = randomBytes(9).toString("base64url");
    db.transaction(() => {
      db.prepare("UPDATE users SET password_hash = ?, must_change_password = 1 WHERE id = ?").run(hashPassword(temporary), user.id);
      db.prepare("DELETE FROM sessions WHERE user_id = ?").run(user.id);
    })();
    console.log(`Temporary password for ${user.username}: ${temporary}`);
    console.log("They're signed out everywhere and must choose a new password at their next sign-in.");
    console.log("To read their message history again they'll need their old password (or reset their keys).");
    break;
  }
  default:
    usage();
}
