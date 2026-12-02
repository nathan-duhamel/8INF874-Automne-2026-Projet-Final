import "server-only";
import Database from "better-sqlite3";
import fs from "node:fs";
import path from "node:path";
import { randomBytes } from "node:crypto";

const DB_PATH = process.env.DATABASE_PATH ?? path.join(process.cwd(), "data", "messenger.db");

// The messenger's tables: accounts, teams (group chats), direct and team messages, and
// end-to-end encryption (key directory, relay and history archive). The server only ever
// holds public keys and ciphertext; see lib/server/e2ee.ts.
const SCHEMA = `
CREATE TABLE IF NOT EXISTS teams (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
  invite_code TEXT NOT NULL UNIQUE,
  owner_id    TEXT NOT NULL,
  created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id                   TEXT PRIMARY KEY,
  username             TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash        TEXT NOT NULL,
  team_id              TEXT REFERENCES teams(id) ON DELETE SET NULL,
  team_joined_at       INTEGER,
  -- set by "npm run admin -- reset-password": nothing works until a new password is chosen
  must_change_password INTEGER NOT NULL DEFAULT 0,
  last_seen_at         INTEGER,
  created_at           INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS users_team ON users(team_id);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);

-- direct messages: ciphertext NULL only once deleted (the row stays as a marker)
CREATE TABLE IF NOT EXISTS messages (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  sender_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  recipient_id  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body          TEXT NOT NULL,
  created_at    INTEGER NOT NULL,
  client_id     TEXT,                -- sender-chosen message ID, bound into the encryption
  sender_device TEXT,
  iv            TEXT,
  ciphertext    TEXT,
  media         TEXT,                -- JSON list of attached media IDs
  deleted_at    INTEGER
);
CREATE INDEX IF NOT EXISTS messages_pair ON messages(sender_id, recipient_id, id);
CREATE INDEX IF NOT EXISTS messages_recipient ON messages(recipient_id, id);
CREATE UNIQUE INDEX IF NOT EXISTS messages_client ON messages(sender_id, client_id) WHERE client_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS chat_reads (
  user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  peer_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  last_read_id INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, peer_id)
);

-- team group chat (sender_id NULL = a system line: joins, leaves...)
CREATE TABLE IF NOT EXISTS team_messages (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  team_id       TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
  sender_id     TEXT REFERENCES users(id) ON DELETE SET NULL,
  kind          TEXT NOT NULL DEFAULT 'user' CHECK (kind IN ('user', 'system')),
  body          TEXT NOT NULL,
  created_at    INTEGER NOT NULL,
  client_id     TEXT,
  sender_device TEXT,
  iv            TEXT,
  ciphertext    TEXT,
  media         TEXT,
  deleted_at    INTEGER
);
CREATE INDEX IF NOT EXISTS team_messages_team ON team_messages(team_id, id);
CREATE INDEX IF NOT EXISTS team_messages_sender ON team_messages(sender_id);
CREATE UNIQUE INDEX IF NOT EXISTS team_messages_client ON team_messages(sender_id, client_id) WHERE client_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS team_chat_reads (
  user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  team_id      TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
  last_read_id INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, team_id)
);

-- one row per account: its public identity and its encrypted key material
CREATE TABLE IF NOT EXISTS e2ee_accounts (
  user_id         TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  identity        TEXT NOT NULL,   -- public: { sig, dh, dhSig } (JWK)
  key_backup      TEXT NOT NULL,   -- master key wrapped under the password (Argon2id + AES-GCM)
  identity_backup TEXT NOT NULL,   -- identity private keys, sealed under the master key
  keyring         TEXT,            -- contacts' pinned identities, sealed under the master key
  keyring_version INTEGER NOT NULL DEFAULT 0,
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL
);

-- each signed-in browser is a device with its own prekeys and sessions
CREATE TABLE IF NOT EXISTS e2ee_devices (
  id           TEXT PRIMARY KEY,
  user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  label        TEXT,
  spk_id       INTEGER NOT NULL,
  spk          TEXT NOT NULL,      -- signed prekey (JWK)
  spk_sig      TEXT NOT NULL,
  created_at   INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS e2ee_devices_user ON e2ee_devices(user_id);

-- one-time prekeys: each is handed out once, then deleted
CREATE TABLE IF NOT EXISTS e2ee_prekeys (
  device_id TEXT NOT NULL REFERENCES e2ee_devices(id) ON DELETE CASCADE,
  id        INTEGER NOT NULL,
  key       TEXT NOT NULL,
  PRIMARY KEY (device_id, id)
);

-- the relay: Double Ratchet envelopes waiting for a device, deleted once it has them
CREATE TABLE IF NOT EXISTS e2ee_envelopes (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id     TEXT NOT NULL REFERENCES e2ee_devices(id) ON DELETE CASCADE,
  kind          TEXT NOT NULL CHECK (kind IN ('dm', 'team')),
  message_id    INTEGER NOT NULL,
  sender_device TEXT NOT NULL,
  header        TEXT NOT NULL,
  body          TEXT NOT NULL,
  created_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS e2ee_envelopes_device ON e2ee_envelopes(device_id, id);
CREATE INDEX IF NOT EXISTS e2ee_envelopes_message ON e2ee_envelopes(kind, message_id);

-- history: each user's copy of a message's content key, wrapped under their archive key.
-- sealed = 1: an account copy (sealed by the sender to the recipient's identity), kept
-- until one of the recipient's devices replaces it with an archive copy
CREATE TABLE IF NOT EXISTS e2ee_archive (
  user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind       TEXT NOT NULL CHECK (kind IN ('dm', 'team')),
  message_id INTEGER NOT NULL,
  wrapped    TEXT NOT NULL,
  sealed     INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, kind, message_id)
);
CREATE INDEX IF NOT EXISTS e2ee_archive_message ON e2ee_archive(kind, message_id);

-- envelopes and archive copies point at either table, so they're cleaned up by trigger
CREATE TRIGGER IF NOT EXISTS e2ee_dm_gone AFTER DELETE ON messages BEGIN
  DELETE FROM e2ee_envelopes WHERE kind = 'dm' AND message_id = OLD.id;
  DELETE FROM e2ee_archive WHERE kind = 'dm' AND message_id = OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS e2ee_team_gone AFTER DELETE ON team_messages BEGIN
  DELETE FROM e2ee_envelopes WHERE kind = 'team' AND message_id = OLD.id;
  DELETE FROM e2ee_archive WHERE kind = 'team' AND message_id = OLD.id;
END;
`;

// Next.js can evaluate a module more than once (per route bundle, and again on
// every HMR reload in dev), so the connection lives on globalThis.
const g = globalThis as unknown as { __messengerDb?: Database.Database };

/** Ordered schema upgrades; PRAGMA user_version records how many have run. Append only. */
const MIGRATIONS: ((conn: Database.Database) => void)[] = [(conn) => conn.exec(SCHEMA)];

function open(): Database.Database {
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
  const conn = new Database(DB_PATH);
  conn.pragma("journal_mode = WAL");
  conn.pragma("foreign_keys = ON");
  const version = conn.pragma("user_version", { simple: true }) as number;
  for (let v = version; v < MIGRATIONS.length; v++) {
    conn.transaction(() => {
      MIGRATIONS[v](conn);
      conn.pragma(`user_version = ${v + 1}`);
    })();
  }
  return conn;
}

export const DATABASE_FILE = DB_PATH;

export function db(): Database.Database {
  return (g.__messengerDb ??= open());
}

/** Crockford base32 - no I, L, O or U, so IDs are easy to read out loud and type in. */
const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export function randomCode(length: number): string {
  const bytes = randomBytes(length);
  let out = "";
  for (let i = 0; i < length; i++) out += ALPHABET[bytes[i] & 31];
  return out;
}

/** Normalizes something a person typed ("#k7q2-m9xa", "k7q2 m9xa") to the stored form. */
export function normalizeCode(input: string): string {
  return input
    .toUpperCase()
    .replace(/[\s#-]/g, "")
    .replace(/[IL]/g, "1")
    .replace(/O/g, "0");
}
