import "server-only";
import { db } from "./db";
import { HttpError } from "./http";
import { mediaDb } from "./media-db";

/**
 * Every account gets the same storage quota, counting sent messages, uploaded
 * attachments and encryption keys. Changes that would exceed it are refused (see
 * assertStorage), except encryption bookkeeping, which other people's messages create too.
 */
export const STORAGE_QUOTA = 100 * 1024 * 1024;

/** SQLite's LENGTH() counts characters for TEXT; casting to BLOB counts bytes. */
const bytes = (col: string) => `COALESCE(LENGTH(CAST(${col} AS BLOB)), 0)`;

/** Bytes the server keeps for one account. */
export function storageUsed(userId: string): number {
  const conn = db();
  const one = (sql: string) => (conn.prepare(sql).get(userId) as { n: number }).n;

  const media = (mediaDb().prepare("SELECT COALESCE(SUM(size), 0) AS n FROM media WHERE owner_id = ?").get(userId) as { n: number }).n;
  const messageCols = `${bytes("body")} + ${bytes("ciphertext")} + ${bytes("iv")} + ${bytes("media")}`;
  const dms = one(`SELECT COALESCE(SUM(${messageCols}), 0) AS n FROM messages WHERE sender_id = ?`);
  const team = one(`SELECT COALESCE(SUM(${messageCols}), 0) AS n FROM team_messages WHERE sender_id = ?`);
  const account = one(
    `SELECT COALESCE(SUM(${bytes("identity")} + ${bytes("key_backup")} + ${bytes("identity_backup")} + ${bytes("keyring")}), 0) AS n
     FROM e2ee_accounts WHERE user_id = ?`
  );
  const devices = one(`SELECT COALESCE(SUM(${bytes("spk")} + ${bytes("spk_sig")} + ${bytes("label")}), 0) AS n FROM e2ee_devices WHERE user_id = ?`);
  const prekeys = one(
    `SELECT COALESCE(SUM(${bytes("p.key")}), 0) AS n FROM e2ee_prekeys p JOIN e2ee_devices d ON d.id = p.device_id WHERE d.user_id = ?`
  );
  const archive = one(`SELECT COALESCE(SUM(${bytes("wrapped")}), 0) AS n FROM e2ee_archive WHERE user_id = ?`);
  return media + dms + team + account + devices + prekeys + archive;
}

const mb = (n: number) => `${Math.round(n / (1024 * 1024))} MB`;

/** Refuses a change that would go over quota. */
export function assertStorage(userId: string, adding: number) {
  if (adding <= 0) return;
  const used = storageUsed(userId);
  if (used + adding > STORAGE_QUOTA) {
    throw new HttpError(
      413,
      `Your storage is full (${mb(used)} of ${mb(STORAGE_QUOTA)} used). Free up some space first.`,
      "STORAGE_FULL"
    );
  }
}

/** What a sent message adds to the sender's storage (matches how storageUsed counts it). */
export function messageBytes(send: { ciphertext: string; iv: string; media: string[] }): number {
  return (
    Buffer.byteLength(send.ciphertext) +
    Buffer.byteLength(send.iv) +
    (send.media.length ? Buffer.byteLength(JSON.stringify(send.media)) : 0)
  );
}
