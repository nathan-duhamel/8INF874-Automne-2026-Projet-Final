import "server-only";
import Database from "better-sqlite3";
import fs from "node:fs";
import path from "node:path";

// Uploaded attachments live in their own SQLite database, apart from the main one:
// binary data never bloats the text tables (or their backups). Everything in here
// was encrypted in the browser before upload; the server can't read any of it.
const MEDIA_PATH = process.env.MEDIA_DATABASE_PATH ?? path.join(process.cwd(), "data", "media.db");

const SCHEMA = `
-- The bytes, content-addressed: identical uploads are stored once.
CREATE TABLE IF NOT EXISTS blobs (
  sha256     TEXT PRIMARY KEY,
  size       INTEGER NOT NULL,
  data       BLOB NOT NULL,
  created_at INTEGER NOT NULL
);

-- What was uploaded, by whom, and who may download it. Kept apart from the bytes so
-- permission checks never page through blob data.
CREATE TABLE IF NOT EXISTS media (
  id         TEXT PRIMARY KEY,         -- random, unguessable
  owner_id   TEXT NOT NULL,            -- a user in the main database
  kind       TEXT NOT NULL CHECK (kind IN ('attachment')),
  -- who can read it (see canRead in lib/server/media.ts):
  --   team: members of team scope_id       conversation: the two users in scope_id ("A:B")
  access     TEXT NOT NULL CHECK (access IN ('team', 'conversation')),
  scope_id   TEXT,
  mime       TEXT NOT NULL,
  size       INTEGER NOT NULL,
  sha256     TEXT NOT NULL REFERENCES blobs(sha256),
  created_at INTEGER NOT NULL,
  -- set once the message carrying its key is sent; uploads never linked are cleaned up
  linked_at  INTEGER
);
CREATE INDEX IF NOT EXISTS media_owner ON media(owner_id, kind, created_at);
CREATE INDEX IF NOT EXISTS media_blob ON media(sha256);
CREATE INDEX IF NOT EXISTS media_unlinked ON media(kind, linked_at, created_at);
`;

const g = globalThis as unknown as { __messengerMediaDb?: Database.Database };

/** Ordered schema upgrades; PRAGMA user_version records how many have run. Append only. */
const MIGRATIONS: ((conn: Database.Database) => void)[] = [(conn) => conn.exec(SCHEMA)];

function open(): Database.Database {
  fs.mkdirSync(path.dirname(MEDIA_PATH), { recursive: true });
  const conn = new Database(MEDIA_PATH);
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

export const MEDIA_DATABASE_FILE = MEDIA_PATH;

export function mediaDb(): Database.Database {
  return (g.__messengerMediaDb ??= open());
}
