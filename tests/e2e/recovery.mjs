// A password reset from the CLI (npm run admin -- reset-password) and what follows:
// the account is fenced off until a new password is chosen, the encrypted key backup
// survives untouched (only the old password opens it), and a normal password change
// stores the re-wrapped backup the browser sends.
import { spawnSync } from "node:child_process";
import path from "node:path";
import { client, done, ok, suffix } from "./helpers.mjs";
import { generateIdentity } from "../../lib/e2ee/x3dh.ts";
import { unwrapMasterKey, wrapMasterKey } from "../../lib/e2ee/backup.ts";
import { randomBytes } from "../../lib/e2ee/primitives.ts";

const DB = process.env.E2E_DB;
if (!DB) {
  console.log("SKIP  recovery suite needs E2E_DB (the server's database file)");
  done();
}

const root = path.resolve(import.meta.dirname, "..", "..");
const PW = "first-password-123";
const NEW_PW = "second-password-456";
const KDF = { m: 19456, t: 1, p: 1 };
const name = `rita_${suffix()}`;
const rita = client();

let r = await rita.req("/api/auth/register", { username: name, password: PW });
const userId = r.data.user.id;

// set up encryption, with the master key wrapped under the first password
const master = randomBytes(32);
const id = await generateIdentity();
const keyBackup = await wrapMasterKey(master, PW, userId, KDF);
r = await rita.req("/api/e2ee/account", { password: PW, identity: id.pub, keyBackup, identityBackup: "AAAA" });
ok(r.status < 300, "encryption account set up");

// ---------- reset from the CLI ----------

const cli = spawnSync(process.execPath, ["scripts/admin.mjs", "reset-password", name], {
  cwd: root,
  env: { ...process.env, DATABASE_PATH: DB },
  encoding: "utf8",
});
const temporary = /Temporary password for \S+: (\S+)/.exec(cli.stdout)?.[1];
ok(cli.status === 0 && !!temporary, "the CLI prints a temporary password");

r = await rita.req("/api/auth/me");
ok(r.status === 401, "the reset signs the user out everywhere");

r = await rita.req("/api/auth/login", { username: name, password: PW });
ok(r.status === 401, "the old password no longer signs in");
r = await rita.req("/api/auth/login", { username: name, password: temporary });
ok(r.status === 200 && r.data.user.mustChangePassword === true, "the temporary password signs in, flagged must-change");

r = await rita.req("/api/e2ee/account");
ok(r.status === 403 && r.data.code === "PASSWORD_CHANGE_REQUIRED", "nothing else works until a new password is chosen");
r = await rita.req("/api/chat/conversations");
ok(r.status === 403, "not even the inbox");

r = await rita.req("/api/auth/password", { current: temporary, next: NEW_PW });
ok(r.status === 200, "choosing a new password");
r = await rita.req("/api/auth/me");
ok(r.status === 200 && r.data.user.mustChangePassword === false, "the account is usable again");

// ---------- the key backup after the reset ----------

r = await rita.req("/api/e2ee/account");
const stored = r.data.account?.keyBackup;
ok(r.status === 200 && JSON.stringify(stored) === JSON.stringify(keyBackup), "the server kept the key backup exactly as it was");
let opened = await unwrapMasterKey(stored, PW, userId).catch(() => null);
ok(!!opened && Buffer.from(opened).equals(Buffer.from(master)), "the old password still opens it: history is recoverable");
opened = await unwrapMasterKey(stored, NEW_PW, userId).catch(() => null);
ok(!opened, "the new password doesn't (the server never had the key)");

// the browser recovers with the old password, then re-wraps under the new one
r = await rita.req("/api/e2ee/account", { password: NEW_PW, keyBackup: await wrapMasterKey(master, NEW_PW, userId, KDF) }, { method: "PATCH" });
ok(r.status === 200, "the re-wrapped backup is stored");
r = await rita.req("/api/e2ee/account");
opened = await unwrapMasterKey(r.data.account.keyBackup, NEW_PW, userId).catch(() => null);
ok(!!opened && Buffer.from(opened).equals(Buffer.from(master)), "the new password now opens the same master key");

// a regular password change carries the backup re-wrapped by the browser
r = await rita.req("/api/auth/password", { current: NEW_PW, next: PW, keyBackup: await wrapMasterKey(master, PW, userId, KDF) });
ok(r.status === 200, "changing the password with a re-wrapped backup");
r = await rita.req("/api/e2ee/account");
opened = await unwrapMasterKey(r.data.account.keyBackup, PW, userId).catch(() => null);
ok(!!opened && Buffer.from(opened).equals(Buffer.from(master)), "history stays readable across password changes");

done();
