import "server-only";
// The server's part in end-to-end encryption: a key directory and a relay.
//
// It stores public keys (identities, signed prekeys, one-time prekeys), ciphertext
// (messages, envelopes, wrapped keys) and nothing that could decrypt them. All
// cryptography happens in the browser (lib/e2ee, lib/client/e2ee). What the server
// does enforce:
//   - each one-time prekey is handed out once, then deleted;
//   - a message reaches every device of every recipient, or isn't accepted (so a
//     sender can't silently leave out a device, and learns about new ones);
//   - every recipient account also gets an account copy (lib/e2ee/content.ts), so
//     devices that didn't exist at send time can still read it;
//   - envelopes are deleted as soon as their device has them, account copies as
//     soon as one of the recipient's devices has archived the message;
//   - only participants of a conversation get its ciphertext and archive entries.
// It also checks signatures on what it publishes (clients check them again).

import { checkKeyBackup, type KeyBackup } from "@/lib/e2ee/backup";
import { dmConversation, MAX_ATTACHMENTS, MAX_PAYLOAD_B64, teamConversation } from "@/lib/e2ee/content";
import { isB64 } from "@/lib/e2ee/encoding";
import { publicJwk } from "@/lib/e2ee/primitives";
import { checkIdentity, checkSignedPreKey, type IdentityPublic, type SignedPreKey } from "@/lib/e2ee/x3dh";
import type { DeviceInfo, EncryptedFields, InboxEnvelope, KeyDirectoryEntry } from "@/lib/types";
import { db } from "./db";
import { HttpError } from "./http";
import { broadcast } from "./realtime";

/** Most devices one account keeps; registering another drops the least recently used. */
export const MAX_DEVICES = 10;
/** Devices not seen for this long are forgotten (nobody keeps encrypting for them). */
const DEVICE_STALE_MS = 60 * 24 * 3600_000;
const MAX_PREKEYS_PER_DEVICE = 200;
const MAX_ENVELOPES = 200;

export type Kind = "dm" | "team";

const DEVICE_ID = /^[A-Za-z0-9_-]{22}$/;
const CLIENT_ID = /^[A-Za-z0-9_-]{16,64}$/;

export function isDeviceId(v: unknown): v is string {
  return typeof v === "string" && DEVICE_ID.test(v);
}

/** Non-empty base64 decoding to at most `maxBytes`. */
const isB64Safe = (v: unknown, maxBytes: number): v is string => typeof v === "string" && v.length > 0 && isB64(v, { max: maxBytes });

function fail(message: string): never {
  throw new HttpError(400, message);
}

// ---------- accounts ----------

type AccountRow = {
  user_id: string;
  identity: string;
  key_backup: string;
  identity_backup: string;
  keyring: string | null;
  keyring_version: number;
};

export function getAccount(userId: string) {
  const row = db().prepare("SELECT * FROM e2ee_accounts WHERE user_id = ?").get(userId) as AccountRow | undefined;
  if (!row) return null;
  return {
    identity: JSON.parse(row.identity) as IdentityPublic,
    keyBackup: JSON.parse(row.key_backup) as KeyBackup,
    identityBackup: row.identity_backup,
    keyring: row.keyring,
    keyringVersion: row.keyring_version,
  };
}

export function identityOf(userId: string): IdentityPublic | null {
  const row = db().prepare("SELECT identity FROM e2ee_accounts WHERE user_id = ?").get(userId) as { identity: string } | undefined;
  return row ? (JSON.parse(row.identity) as IdentityPublic) : null;
}

/**
 * Publishes an account's identity and stores its encrypted key material. `reset`
 * replaces an existing identity: every device, pending envelope and archive copy
 * goes (they belonged to the old keys), and contacts will see a new safety number.
 */
export async function setupAccount(
  userId: string,
  input: { identity: unknown; keyBackup: unknown; identityBackup: unknown },
  reset: boolean
) {
  let identity: IdentityPublic;
  try {
    identity = await checkIdentity(input.identity);
  } catch {
    fail("Invalid identity keys");
  }
  let keyBackup: KeyBackup;
  try {
    keyBackup = checkKeyBackup(input.keyBackup);
  } catch {
    fail("Invalid key backup");
  }
  if (!isB64Safe(input.identityBackup, 4096)) fail("Invalid identity backup");

  const conn = db();
  const exists = !!conn.prepare("SELECT 1 FROM e2ee_accounts WHERE user_id = ?").get(userId);
  if (exists && !reset) throw new HttpError(409, "Encryption is already set up for this account", "ACCOUNT_EXISTS");
  const now = Date.now();
  conn.transaction(() => {
    if (exists) {
      conn.prepare("DELETE FROM e2ee_devices WHERE user_id = ?").run(userId);
      conn.prepare("DELETE FROM e2ee_archive WHERE user_id = ?").run(userId);
    }
    conn
      .prepare(
        `INSERT INTO e2ee_accounts (user_id, identity, key_backup, identity_backup, keyring, keyring_version, created_at, updated_at)
         VALUES (?, ?, ?, ?, NULL, 0, ?, ?)
         ON CONFLICT (user_id) DO UPDATE SET identity = excluded.identity, key_backup = excluded.key_backup,
           identity_backup = excluded.identity_backup, keyring = NULL, keyring_version = keyring_version + 1,
           updated_at = excluded.updated_at`
      )
      .run(userId, JSON.stringify(identity), JSON.stringify(keyBackup), input.identityBackup as string, now, now);
  })();
  if (exists) broadcast("e2ee-devices", { userId });
}

/** The master key re-wrapped under a new password (same master key: history stays readable). */
export function setKeyBackup(userId: string, raw: unknown) {
  let keyBackup: KeyBackup;
  try {
    keyBackup = checkKeyBackup(raw);
  } catch {
    fail("Invalid key backup");
  }
  db().prepare("UPDATE e2ee_accounts SET key_backup = ?, updated_at = ? WHERE user_id = ?").run(JSON.stringify(keyBackup), Date.now(), userId);
}

/** Saves the sealed keyring if nobody changed it since `version` (another device may have). */
export function setKeyring(userId: string, keyring: unknown, version: unknown): number {
  if (!isB64Safe(keyring, 64 * 1024)) fail("Invalid keyring");
  if (!Number.isSafeInteger(version)) fail("Invalid keyring version");
  const r = db()
    .prepare("UPDATE e2ee_accounts SET keyring = ?, keyring_version = keyring_version + 1, updated_at = ? WHERE user_id = ? AND keyring_version = ?")
    .run(keyring as string, Date.now(), userId, version as number);
  if (r.changes === 0) throw new HttpError(409, "The keyring changed on another device", "KEYRING_CHANGED");
  return (version as number) + 1;
}

// ---------- devices and prekeys ----------

type DeviceRow = { id: string; user_id: string; label: string | null; spk_id: number; spk: string; spk_sig: string; created_at: number; last_seen_at: number };

function checkPreKeys(raw: unknown): { id: number; key: string }[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > 100) fail("Invalid one-time prekeys");
  return raw.map((p) => {
    if (!p || !Number.isSafeInteger(p.id) || p.id < 0) fail("Invalid one-time prekey");
    try {
      return { id: p.id as number, key: JSON.stringify(publicJwk(p.key, "X25519")) };
    } catch {
      fail("Invalid one-time prekey");
    }
  });
}

async function checkSpk(userId: string, deviceId: string, raw: unknown): Promise<SignedPreKey> {
  const identity = identityOf(userId);
  if (!identity) throw new HttpError(409, "Set up encryption first", "NO_ACCOUNT");
  try {
    return await checkSignedPreKey(identity, userId, deviceId, raw);
  } catch {
    fail("Invalid signed prekey");
  }
}

const cleanLabel = (v: unknown) => (typeof v === "string" ? v.replace(/[\u0000-\u001f]/g, "").trim().slice(0, 60) : "") || null;

function insertPreKeys(deviceId: string, preKeys: { id: number; key: string }[]) {
  const conn = db();
  const count = (conn.prepare("SELECT COUNT(*) AS n FROM e2ee_prekeys WHERE device_id = ?").get(deviceId) as { n: number }).n;
  if (count + preKeys.length > MAX_PREKEYS_PER_DEVICE) fail("Too many one-time prekeys");
  const ins = conn.prepare("INSERT OR IGNORE INTO e2ee_prekeys (device_id, id, key) VALUES (?, ?, ?)");
  for (const p of preKeys) ins.run(deviceId, p.id, p.key);
}

export async function registerDevice(userId: string, body: Record<string, unknown>): Promise<DeviceInfo> {
  const id = body.id;
  if (!isDeviceId(id)) fail("Invalid device ID");
  const spk = await checkSpk(userId, id, body.spk);
  const preKeys = checkPreKeys(body.preKeys);
  const conn = db();
  const now = Date.now();
  conn.transaction(() => {
    if (conn.prepare("SELECT 1 FROM e2ee_devices WHERE id = ?").get(id)) throw new HttpError(409, "That device ID is taken");
    // keep the newest devices; whoever falls off has to sign in again to come back
    const extra = conn
      .prepare("SELECT id FROM e2ee_devices WHERE user_id = ? ORDER BY last_seen_at DESC LIMIT -1 OFFSET ?")
      .all(userId, MAX_DEVICES - 1) as { id: string }[];
    for (const d of extra) conn.prepare("DELETE FROM e2ee_devices WHERE id = ?").run(d.id);
    conn
      .prepare("INSERT INTO e2ee_devices (id, user_id, label, spk_id, spk, spk_sig, created_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
      .run(id, userId, cleanLabel(body.label), spk.id, JSON.stringify(spk.key), spk.sig, now, now);
    insertPreKeys(id, preKeys);
  })();
  broadcast("e2ee-devices", { userId });
  return listDevices(userId).find((d) => d.id === id)!;
}

/** The caller's own device, or a 404 the client recognises (it was removed: register a new one). */
export function requireDevice(userId: string, deviceId: unknown): DeviceRow {
  const row = isDeviceId(deviceId)
    ? (db().prepare("SELECT * FROM e2ee_devices WHERE id = ? AND user_id = ?").get(deviceId, userId) as DeviceRow | undefined)
    : undefined;
  if (!row) throw new HttpError(404, "This device isn't registered for encryption any more", "UNKNOWN_DEVICE");
  return row;
}

/** New signed prekey and/or more one-time prekeys. */
export async function updateDevice(userId: string, deviceId: string, body: Record<string, unknown>) {
  requireDevice(userId, deviceId);
  const spk = body.spk === undefined ? null : await checkSpk(userId, deviceId, body.spk);
  const preKeys = checkPreKeys(body.preKeys);
  const conn = db();
  conn.transaction(() => {
    if (spk) conn.prepare("UPDATE e2ee_devices SET spk_id = ?, spk = ?, spk_sig = ? WHERE id = ?").run(spk.id, JSON.stringify(spk.key), spk.sig, deviceId);
    insertPreKeys(deviceId, preKeys);
    conn.prepare("UPDATE e2ee_devices SET last_seen_at = ? WHERE id = ?").run(Date.now(), deviceId);
  })();
}

export function listDevices(userId: string): DeviceInfo[] {
  const rows = db()
    .prepare(
      `SELECT d.id, d.label, d.created_at, d.last_seen_at, d.spk_id,
              (SELECT COUNT(*) FROM e2ee_prekeys p WHERE p.device_id = d.id) AS prekeys
         FROM e2ee_devices d WHERE d.user_id = ? ORDER BY d.last_seen_at DESC`
    )
    .all(userId) as { id: string; label: string | null; created_at: number; last_seen_at: number; spk_id: number; prekeys: number }[];
  return rows.map((r) => ({ id: r.id, label: r.label, createdAt: r.created_at, lastSeenAt: r.last_seen_at, preKeys: r.prekeys, spkId: r.spk_id }));
}

export function removeDevice(userId: string, deviceId: string): boolean {
  const r = db().prepare("DELETE FROM e2ee_devices WHERE id = ? AND user_id = ?").run(deviceId, userId);
  if (r.changes) broadcast("e2ee-devices", { userId });
  return r.changes > 0;
}

function pruneStaleDevices() {
  const gone = db()
    .prepare("DELETE FROM e2ee_devices WHERE last_seen_at < ? RETURNING user_id")
    .all(Date.now() - DEVICE_STALE_MS) as { user_id: string }[];
  for (const userId of new Set(gone.map((g) => g.user_id))) broadcast("e2ee-devices", { userId });
}

/** userId -> their device IDs (no prekeys consumed). */
export function deviceIdsOf(userIds: string[]): Record<string, string[]> {
  pruneStaleDevices();
  const out: Record<string, string[]> = Object.fromEntries(userIds.map((u) => [u, []]));
  if (!userIds.length) return out;
  const rows = db()
    .prepare(`SELECT id, user_id FROM e2ee_devices WHERE user_id IN (${userIds.map(() => "?").join(",")}) ORDER BY id`)
    .all(...userIds) as { id: string; user_id: string }[];
  for (const r of rows) out[r.user_id].push(r.id);
  return out;
}

/**
 * Prekey bundles for a user's devices (all, or the ones listed), for opening sessions.
 * Each returned one-time prekey is deleted here: it's never handed out twice.
 */
export function keyDirectory(userId: string, only?: string[]): KeyDirectoryEntry | null {
  const identity = identityOf(userId);
  if (!identity) return null;
  const conn = db();
  const devices = conn.prepare("SELECT * FROM e2ee_devices WHERE user_id = ? ORDER BY id").all(userId) as DeviceRow[];
  const takeOpk = conn.prepare(
    `DELETE FROM e2ee_prekeys WHERE rowid = (SELECT rowid FROM e2ee_prekeys WHERE device_id = ? ORDER BY id LIMIT 1) RETURNING id, key`
  );
  const bundles = conn.transaction(() =>
    devices
      .filter((d) => !only || only.includes(d.id))
      .map((d) => {
        const opk = takeOpk.get(d.id) as { id: number; key: string } | undefined;
        return {
          deviceId: d.id,
          spk: { id: d.spk_id, key: JSON.parse(d.spk), sig: d.spk_sig },
          opk: opk ? { id: opk.id, key: JSON.parse(opk.key) } : null,
        };
      })
  )();
  return { userId, identity, devices: bundles };
}

// ---------- sending: validation and fan-out ----------

export type EncryptedSend = {
  clientId: string;
  deviceId: string;
  iv: string;
  ciphertext: string;
  archive: string;
  envelopes: { device: string; header: string; body: string }[];
  /** recipient userId -> the content key sealed to their account */
  sealed: Record<string, string>;
  media: string[];
};

/** Size of an account copy (see lib/e2ee/content.ts): ephemeral key, nonce, wrapped key, signature. */
const SEALED_BYTES = 32 + 12 + 48 + 64;

/** Validates the shape of an encrypted message as sent by a client. */
export function parseEncryptedSend(userId: string, body: Record<string, unknown>): EncryptedSend {
  const { clientId, deviceId, iv, ciphertext, archive, envelopes, media, sealed } = body;
  if (typeof clientId !== "string" || !CLIENT_ID.test(clientId)) fail("Invalid message ID");
  requireDevice(userId, deviceId);
  if (!isB64(iv, { len: 12 })) fail("Invalid nonce");
  if (!isB64Safe(ciphertext, MAX_PAYLOAD_B64)) throw new HttpError(413, "Message is too large");
  if (!isB64Safe(archive, 200)) fail("Invalid archive key");
  if (!Array.isArray(envelopes) || envelopes.length > MAX_ENVELOPES) fail("Invalid envelopes");
  const seen = new Set<string>();
  const env = envelopes.map((e) => {
    if (!e || typeof e !== "object" || !isDeviceId(e.device) || seen.has(e.device)) fail("Invalid envelope");
    seen.add(e.device);
    const header = JSON.stringify(e.header ?? null);
    if (header.length > 2000 || typeof e.header !== "object" || !e.header) fail("Invalid envelope header");
    if (!isB64Safe(e.body, 1024)) fail("Invalid envelope body");
    return { device: e.device as string, header, body: e.body as string };
  });
  const sealedCopies = sealed === undefined ? {} : sealed;
  if (!sealedCopies || typeof sealedCopies !== "object" || Array.isArray(sealedCopies) || Object.keys(sealedCopies).length > MAX_ENVELOPES) {
    fail("Invalid account copies");
  }
  for (const [userId, v] of Object.entries(sealedCopies)) {
    if (userId.length > 32 || !isB64(v, { len: SEALED_BYTES })) fail("Invalid account copy");
  }
  const mediaIds = media === undefined ? [] : media;
  if (!Array.isArray(mediaIds) || mediaIds.length > MAX_ATTACHMENTS || !mediaIds.every((m) => typeof m === "string" && /^[A-Za-z0-9_-]{24}$/.test(m))) {
    fail("Invalid attachments");
  }
  return {
    clientId,
    deviceId: deviceId as string,
    iv: iv as string,
    ciphertext: ciphertext as string,
    archive: archive as string,
    envelopes: env,
    sealed: sealedCopies as Record<string, string>,
    media: [...new Set(mediaIds as string[])],
  };
}

/** Which of these users have set up encryption (have a published identity). */
export function accountsOf(userIds: string[]): string[] {
  if (!userIds.length) return [];
  const rows = db()
    .prepare(`SELECT user_id FROM e2ee_accounts WHERE user_id IN (${userIds.map(() => "?").join(",")}) ORDER BY user_id`)
    .all(...userIds) as { user_id: string }[];
  return rows.map((r) => r.user_id);
}

function sameSet(a: string[], b: string[]) {
  const x = [...a].sort();
  const y = [...b].sort();
  return x.length === y.length && x.every((v, i) => v === y[i]);
}

/**
 * What a message must reach: an envelope for every device of every recipient, and
 * an account copy for every recipient that has encryption set up. The sender's other
 * devices need neither: they read the sender's archive copy.
 */
export function requireAllDevices(recipients: string[], send: EncryptedSend): Record<string, string[]> {
  const devices = deviceIdsOf(recipients);
  const accounts = accountsOf(recipients);
  if (!sameSet(Object.values(devices).flat(), send.envelopes.map((e) => e.device)) || !sameSet(accounts, Object.keys(send.sealed))) {
    throw new HttpError(409, "The recipients' devices changed", "DEVICES_CHANGED", { devices, accounts });
  }
  return devices;
}

export function storeEnvelopes(kind: Kind, messageId: number, senderId: string, send: EncryptedSend, now: number) {
  const conn = db();
  const ins = conn.prepare(
    "INSERT INTO e2ee_envelopes (device_id, kind, message_id, sender_device, header, body, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
  );
  for (const e of send.envelopes) ins.run(e.device, kind, messageId, send.deviceId, e.header, e.body, now);
  const archive = conn.prepare("INSERT OR IGNORE INTO e2ee_archive (user_id, kind, message_id, wrapped, sealed) VALUES (?, ?, ?, ?, ?)");
  archive.run(senderId, kind, messageId, send.archive, 0);
  for (const [userId, sealed] of Object.entries(send.sealed)) archive.run(userId, kind, messageId, sealed, 1);
  conn.prepare("UPDATE e2ee_devices SET last_seen_at = ? WHERE id = ?").run(now, send.deviceId);
}

/** The encrypted part of a stored message, as one viewer gets it (with their archive entry, if any). */
export function encryptedFields(
  r: { client_id: string | null; sender_device: string | null; iv: string | null; ciphertext: string | null },
  key: { wrapped?: string | null; key_sealed?: number | null }
): EncryptedFields | null {
  if (!r.ciphertext || !r.client_id || !r.iv) return null;
  const sealed = !!key.key_sealed;
  return {
    clientId: r.client_id,
    senderDevice: r.sender_device ?? "",
    iv: r.iv,
    ciphertext: r.ciphertext,
    wrappedKey: sealed ? null : (key.wrapped ?? null),
    sealedKey: sealed ? (key.wrapped ?? null) : null,
  };
}

/** The viewer's (@me) archive entry for each message, for the queries of chat.ts and team-chat.ts. */
export const archiveJoin = (kind: Kind) => `LEFT JOIN e2ee_archive a ON a.user_id = @me AND a.kind = '${kind}' AND a.message_id = m.id`;
export const ARCHIVE_COLUMNS = "a.wrapped, a.sealed AS key_sealed";

// ---------- receiving: the device inbox ----------

/** Envelopes waiting for one of the caller's devices, each with the message it belongs to. */
export function inbox(userId: string, deviceId: string): { envelopes: InboxEnvelope[]; preKeys: number; spkId: number } {
  const device = requireDevice(userId, deviceId);
  const conn = db();
  conn.prepare("UPDATE e2ee_devices SET last_seen_at = ? WHERE id = ?").run(Date.now(), deviceId);
  const rows = conn
    .prepare(
      `SELECT e.id, e.kind, e.message_id, e.sender_device, e.header, e.body,
              COALESCE(d.sender_id, t.sender_id) AS sender_id, d.recipient_id, t.team_id,
              COALESCE(d.client_id, t.client_id) AS client_id, COALESCE(d.iv, t.iv) AS iv,
              COALESCE(d.ciphertext, t.ciphertext) AS ciphertext, COALESCE(d.created_at, t.created_at) AS created_at
         FROM e2ee_envelopes e
         LEFT JOIN messages d ON e.kind = 'dm' AND d.id = e.message_id
         LEFT JOIN team_messages t ON e.kind = 'team' AND t.id = e.message_id
        WHERE e.device_id = ?
        ORDER BY e.id
        LIMIT 200`
    )
    .all(deviceId) as {
    id: number;
    kind: Kind;
    message_id: number;
    sender_device: string;
    header: string;
    body: string;
    sender_id: string | null;
    recipient_id: string | null;
    team_id: string | null;
    client_id: string | null;
    iv: string | null;
    ciphertext: string | null;
    created_at: number | null;
  }[];
  const envelopes: InboxEnvelope[] = [];
  for (const r of rows) {
    if (!r.sender_id || !r.ciphertext || !r.client_id || !r.iv) continue; // message gone (sender deleted...)
    envelopes.push({
      id: r.id,
      kind: r.kind,
      messageId: r.message_id,
      senderId: r.sender_id,
      senderDevice: r.sender_device,
      conversation: r.kind === "dm" ? dmConversation(r.sender_id, r.recipient_id!) : teamConversation(r.team_id!),
      clientId: r.client_id,
      iv: r.iv,
      ciphertext: r.ciphertext,
      createdAt: r.created_at!,
      header: JSON.parse(r.header),
      body: r.body,
    });
  }
  const preKeys = (conn.prepare("SELECT COUNT(*) AS n FROM e2ee_prekeys WHERE device_id = ?").get(deviceId) as { n: number }).n;
  return { envelopes, preKeys, spkId: device.spk_id };
}

/** Whether `userId` took part in a message (may read it and keep a copy of its key). */
function isParticipant(userId: string, teamId: string | null, kind: Kind, messageId: number): boolean {
  if (kind === "dm") {
    return !!db().prepare("SELECT 1 FROM messages WHERE id = ? AND (sender_id = ? OR recipient_id = ?)").get(messageId, userId, userId);
  }
  return !!teamId && !!db().prepare("SELECT 1 FROM team_messages WHERE id = ? AND team_id = ?").get(messageId, teamId);
}

/**
 * A device has opened envelopes or account copies: store the user's archive copies
 * of the content keys (replacing account copies), then delete the envelopes (in one
 * transaction, so nothing is lost between).
 */
export function acknowledge(user: { id: string; teamId: string | null }, deviceId: string, body: Record<string, unknown>) {
  requireDevice(user.id, deviceId);
  const ids = body.ids;
  const archive = body.archive ?? [];
  if (!Array.isArray(ids) || ids.length > 500 || !ids.every((i) => Number.isSafeInteger(i))) fail("Invalid envelope IDs");
  if (!Array.isArray(archive) || archive.length > 500) fail("Invalid archive entries");
  const entries = archive.map((a) => {
    if (!a || (a.kind !== "dm" && a.kind !== "team") || !Number.isSafeInteger(a.messageId) || !isB64Safe(a.wrapped, 200)) fail("Invalid archive entry");
    return { kind: a.kind as Kind, messageId: a.messageId as number, wrapped: a.wrapped as string };
  });
  const conn = db();
  conn.transaction(() => {
    const ins = conn.prepare(
      `INSERT INTO e2ee_archive (user_id, kind, message_id, wrapped, sealed) VALUES (?, ?, ?, ?, 0)
       ON CONFLICT (user_id, kind, message_id) DO UPDATE SET wrapped = excluded.wrapped, sealed = 0 WHERE e2ee_archive.sealed = 1`
    );
    for (const e of entries) if (isParticipant(user.id, user.teamId, e.kind, e.messageId)) ins.run(user.id, e.kind, e.messageId, e.wrapped);
    const del = conn.prepare("DELETE FROM e2ee_envelopes WHERE id = ? AND device_id = ?");
    for (const id of ids as number[]) del.run(id, deviceId);
  })();
}

/**
 * Who a new message must be encrypted for: every device of the DM peer, or of
 * every other member of the caller's team, plus an account copy for each of them
 * in `accounts`. Users who never set up encryption are listed in `missing` (they
 * can't receive encrypted messages until they sign in once).
 */
export function recipientsFor(user: { id: string; teamId: string | null }, target: { peerId: string } | { team: true }) {
  let ids: string[];
  if ("peerId" in target) {
    if (target.peerId === user.id || !db().prepare("SELECT 1 FROM users WHERE id = ?").get(target.peerId)) {
      throw new HttpError(404, "No user with that ID");
    }
    ids = [target.peerId];
  } else {
    if (!user.teamId) throw new HttpError(409, "You're not on a team");
    ids = (db().prepare("SELECT id FROM users WHERE team_id = ? AND id != ?").all(user.teamId, user.id) as { id: string }[]).map((r) => r.id);
  }
  const devices = deviceIdsOf(ids);
  const accounts = accountsOf(ids);
  return { devices, accounts, missing: ids.filter((id) => !accounts.includes(id)) };
}

/** The caller's archive entries for some messages: archive copies (`keys`) and account copies (`sealed`). */
export function archiveFor(userId: string, kind: Kind, ids: number[]) {
  const keys: Record<number, string> = {};
  const sealed: Record<number, string> = {};
  if (!ids.length) return { keys, sealed };
  const rows = db()
    .prepare(`SELECT message_id, wrapped, sealed FROM e2ee_archive WHERE user_id = ? AND kind = ? AND message_id IN (${ids.map(() => "?").join(",")})`)
    .all(userId, kind, ...ids) as { message_id: number; wrapped: string; sealed: number }[];
  for (const r of rows) (r.sealed ? sealed : keys)[r.message_id] = r.wrapped;
  return { keys, sealed };
}
