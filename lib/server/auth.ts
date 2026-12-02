import "server-only";
import { createHash, randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { cookies, headers } from "next/headers";
import { db, randomCode } from "./db";
import { HttpError, isHttps } from "./http";
import type { SessionUser } from "@/lib/types";

// Over HTTPS the cookie gets the __Host- prefix: the browser then only accepts it
// with Secure, Path=/ and no Domain, so a sibling subdomain can't plant or
// overwrite it. Plain-HTTP setups (localhost, a LAN) fall back to the bare name.
const COOKIE_SECURE = "__Host-messenger_session";
const COOKIE_PLAIN = "messenger_session";
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export const USERNAME_RE = /^[a-zA-Z0-9_-]{3,20}$/;
export const PASSWORD_MIN = 8;
export const PASSWORD_MAX = 128;
/** Anything longer can't be a real password; refuse it before hashing so it can't be used to burn CPU. */
const PASSWORD_HARD_MAX = 1024;

// ---------- passwords ----------

// scrypt with the cost recorded in each hash, so it can be raised later.
// N = 2^15, r = 8 -> 32 MiB of memory per hash. This is the *server's* check of the
// password; the encryption keys are wrapped in the browser with a separate Argon2id
// derivation (lib/e2ee/backup.ts), so this hash can't unwrap them.
const COST = { logN: 15, r: 8, p: 1 };
const KEYLEN = 64;

type Cost = typeof COST;

function scryptAsync(password: string, salt: Buffer, cost: Cost): Promise<Buffer> {
  const N = 2 ** cost.logN;
  return new Promise((resolve, reject) => {
    scrypt(password, salt, KEYLEN, { N, r: cost.r, p: cost.p, maxmem: 256 * N * cost.r }, (err, key) =>
      err ? reject(err) : resolve(key)
    );
  });
}

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  const key = await scryptAsync(password, salt, COST);
  return `scrypt$${COST.logN}$${COST.r}$${COST.p}$${salt.toString("base64")}$${key.toString("base64")}`;
}

async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split("$");
  if (parts.length !== 6 || parts[0] !== "scrypt") return false;
  const cost = { logN: Number(parts[1]), r: Number(parts[2]), p: Number(parts[3]) };
  if (!(cost.logN >= 10 && cost.logN <= 20 && cost.r >= 1 && cost.r <= 32 && cost.p >= 1 && cost.p <= 4)) return false;
  const expected = Buffer.from(parts[5], "base64");
  const actual = await scryptAsync(password, Buffer.from(parts[4], "base64"), cost);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

// Used when the username doesn't exist, so a failed login takes the same time
// either way and can't be used to enumerate accounts.
let dummyHash: Promise<string> | null = null;

// ---------- users ----------

export function validateCredentials(username: string, password: string) {
  if (!USERNAME_RE.test(username)) {
    throw new HttpError(400, "Username must be 3-20 characters: letters, numbers, _ or -");
  }
  if (password.length < PASSWORD_MIN || password.length > PASSWORD_MAX) {
    throw new HttpError(400, `Password must be ${PASSWORD_MIN}-${PASSWORD_MAX} characters`);
  }
}

export async function createUser(username: string, password: string): Promise<string> {
  validateCredentials(username, password);
  const passwordHash = await hashPassword(password);
  const conn = db();
  const exists = conn.prepare("SELECT 1 FROM users WHERE username = ?").get(username);
  if (exists) throw new HttpError(409, "That username is taken");

  for (let attempt = 0; attempt < 5; attempt++) {
    const id = randomCode(8);
    try {
      conn
        .prepare("INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)")
        .run(id, username, passwordHash, Date.now());
      return id;
    } catch (err) {
      const code = (err as { code?: string }).code;
      if (code === "SQLITE_CONSTRAINT_UNIQUE" && String(err).includes("users.username")) {
        throw new HttpError(409, "That username is taken");
      }
      if (code !== "SQLITE_CONSTRAINT_PRIMARYKEY") throw err;
      // ID collision - vanishingly rare, just roll again
    }
  }
  throw new Error("Could not allocate a user ID");
}

/** The user's ID if the password is right, null otherwise. */
export async function checkLogin(username: string, password: string): Promise<string | null> {
  if (password.length > PASSWORD_HARD_MAX) return null;
  const row = db().prepare("SELECT id, password_hash FROM users WHERE username = ?").get(username) as
    | { id: string; password_hash: string }
    | undefined;
  if (!row) {
    await verifyPassword(password, await (dummyHash ??= hashPassword("not-a-real-password")));
    return null;
  }
  return (await verifyPassword(password, row.password_hash)) ? row.id : null;
}

/** Re-checks the signed-in user's password (setting up keys, password change). */
export async function verifyUserPassword(userId: string, password: string): Promise<boolean> {
  if (password.length > PASSWORD_HARD_MAX) return false;
  const row = db().prepare("SELECT password_hash FROM users WHERE id = ?").get(userId) as
    | { password_hash: string }
    | undefined;
  return !!row && (await verifyPassword(password, row.password_hash));
}

/**
 * Sets a password. `temporary` (an admin reset from the CLI) makes the user pick a
 * new one before they can do anything else; choosing their own clears that.
 */
export async function setPassword(userId: string, password: string, opts: { temporary?: boolean } = {}) {
  if (password.length < PASSWORD_MIN || password.length > PASSWORD_MAX) {
    throw new HttpError(400, `Password must be ${PASSWORD_MIN}-${PASSWORD_MAX} characters`);
  }
  db()
    .prepare("UPDATE users SET password_hash = ?, must_change_password = ? WHERE id = ?")
    .run(await hashPassword(password), opts.temporary ? 1 : 0, userId);
}

export function touchLastSeen(userId: string) {
  db().prepare("UPDATE users SET last_seen_at = ? WHERE id = ?").run(Date.now(), userId);
}

// ---------- sessions ----------

export function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

async function readToken(): Promise<string | undefined> {
  const jar = await cookies();
  return jar.get(COOKIE_SECURE)?.value ?? jar.get(COOKIE_PLAIN)?.value;
}

/** The hashed token of the session making this request (to tie live connections to it). */
export async function currentSessionKey(): Promise<string | null> {
  const token = await readToken();
  return token ? hashToken(token) : null;
}

export async function startSession(userId: string) {
  const token = randomBytes(32).toString("base64url");
  const expires = Date.now() + SESSION_TTL_MS;
  const conn = db();
  conn.prepare("DELETE FROM sessions WHERE expires_at < ?").run(Date.now());
  conn
    .prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
    .run(hashToken(token), userId, expires);
  touchLastSeen(userId);

  const secure = isHttps(await headers());
  const jar = await cookies();
  jar.set(secure ? COOKIE_SECURE : COOKIE_PLAIN, token, {
    httpOnly: true,
    sameSite: "lax",
    secure,
    path: "/",
    expires: new Date(expires),
  });
  // never leave an older session cookie lying around next to the new one
  jar.delete(secure ? COOKIE_PLAIN : COOKIE_SECURE);
}

export async function endSession() {
  const token = await readToken();
  if (token) db().prepare("DELETE FROM sessions WHERE token_hash = ?").run(hashToken(token));
  const jar = await cookies();
  jar.delete(COOKIE_SECURE);
  jar.delete(COOKIE_PLAIN);
}

/** Revokes every session a user has, optionally keeping the one making this request. */
export async function endAllSessions(userId: string, opts: { keepCurrent?: boolean } = {}) {
  const current = opts.keepCurrent ? await readToken() : undefined;
  db()
    .prepare("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?")
    .run(userId, current ? hashToken(current) : "");
}

/** For long-lived connections: is this session still usable (exists, not expired, no forced password change)? */
export function sessionIsActive(tokenHash: string): boolean {
  const row = db()
    .prepare(
      `SELECT 1 FROM sessions s JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ? AND s.expires_at > ? AND u.must_change_password = 0`
    )
    .get(tokenHash, Date.now());
  return !!row;
}

type SessionUserRow = {
  id: string;
  username: string;
  team_id: string | null;
  team_name: string | null;
  must_change_password: number;
};

const toSessionUser = (row: SessionUserRow): SessionUser => ({
  id: row.id,
  username: row.username,
  teamId: row.team_id,
  teamName: row.team_name,
  mustChangePassword: !!row.must_change_password,
});

const USER_COLUMNS = "u.id, u.username, u.team_id, u.must_change_password, t.name AS team_name";

/** Used right after login/register, when the new cookie isn't readable yet. */
export function loadSessionUser(userId: string): SessionUser {
  const row = db()
    .prepare(`SELECT ${USER_COLUMNS} FROM users u LEFT JOIN teams t ON t.id = u.team_id WHERE u.id = ?`)
    .get(userId) as SessionUserRow;
  return toSessionUser(row);
}

/** The signed-in user, including whether they must change their password first. */
export async function getCurrentUser(): Promise<SessionUser | null> {
  const token = await readToken();
  if (!token) return null;
  const row = db()
    .prepare(
      `SELECT ${USER_COLUMNS}
         FROM sessions s
         JOIN users u ON u.id = s.user_id
         LEFT JOIN teams t ON t.id = u.team_id
        WHERE s.token_hash = ? AND s.expires_at > ?`
    )
    .get(hashToken(token), Date.now()) as SessionUserRow | undefined;
  return row ? toSessionUser(row) : null;
}

/** The signed-in user, for an API route. One that must change its password first gets 403 unless the route opts in. */
export async function requireUser(opts: { allowPasswordChange?: boolean } = {}): Promise<SessionUser> {
  const user = await getCurrentUser();
  if (!user) throw new HttpError(401, "Not signed in");
  if (user.mustChangePassword && !opts.allowPasswordChange) {
    throw new HttpError(403, "Choose a new password first", "PASSWORD_CHANGE_REQUIRED");
  }
  return user;
}
