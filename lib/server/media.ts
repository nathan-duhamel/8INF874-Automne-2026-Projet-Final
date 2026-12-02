import "server-only";
import { createHash, randomBytes } from "node:crypto";
import { HttpError } from "./http";
import { mediaDb } from "./media-db";
import { assertStorage } from "./storage";
import type { SessionUser } from "@/lib/types";

export type MediaAccess = "team" | "conversation";

export type MediaRow = {
  id: string;
  owner_id: string;
  kind: "attachment";
  access: MediaAccess;
  scope_id: string | null;
  mime: string;
  size: number;
  sha256: string;
  created_at: number;
  linked_at: number | null;
};

/** A chat attachment as uploaded: encrypted in the browser (nonce + ciphertext + tag), so opaque here. */
export const ATTACHMENT_MAX_BYTES = 16 * 1024 * 1024 + 28;
/** Uploads that never made it into a sent message are deleted after this long. */
const UNLINKED_TTL_MS = 6 * 3600_000;

/** The scope_id of a direct conversation: both user IDs, sorted, so either side computes the same key. */
export const conversationKey = (a: string, b: string) => [a, b].sort().join(":");

// ---------- reading ----------

export function getMedia(id: string): MediaRow | null {
  if (!/^[A-Za-z0-9_-]{24}$/.test(id)) return null;
  return (mediaDb().prepare("SELECT * FROM media WHERE id = ?").get(id) as MediaRow | undefined) ?? null;
}

export function readBlob(sha256: string): Buffer | null {
  const row = mediaDb().prepare("SELECT data FROM blobs WHERE sha256 = ?").get(sha256) as { data: Buffer } | undefined;
  return row?.data ?? null;
}

/** Whether `viewer` may download this (still encrypted) file: the owner and the conversation's members. */
export function canRead(media: MediaRow, viewer: SessionUser): boolean {
  if (media.owner_id === viewer.id) return true;
  switch (media.access) {
    case "team":
      return !!viewer.teamId && viewer.teamId === media.scope_id;
    case "conversation":
      return (media.scope_id ?? "").split(":").includes(viewer.id);
    default:
      return false;
  }
}

// ---------- writing ----------

/** Deletes media rows matching `where`, then any blob no longer used by another row. */
function deleteWhere(where: string, ...args: unknown[]): number {
  const conn = mediaDb();
  const gone = conn.prepare(`DELETE FROM media WHERE ${where} RETURNING sha256`).all(...args) as { sha256: string }[];
  const dropBlob = conn.prepare("DELETE FROM blobs WHERE sha256 = ? AND NOT EXISTS (SELECT 1 FROM media WHERE sha256 = ?)");
  for (const { sha256 } of gone) dropBlob.run(sha256, sha256);
  return gone.length;
}

/** Deletes one upload (only if `ownerId` owns it, when given). */
export function deleteMedia(id: string, ownerId?: string): boolean {
  return mediaDb().transaction(() =>
    ownerId ? deleteWhere("id = ? AND owner_id = ?", id, ownerId) > 0 : deleteWhere("id = ?", id) > 0
  )();
}

// ---------- chat attachments ----------

export type AttachmentScope = { access: MediaAccess; scopeId: string };

/**
 * Stores an encrypted chat attachment. The server can't see what it is (the type,
 * name and key travel inside the encrypted message), so it's kept and served as
 * opaque bytes, readable only by the conversation's members.
 */
export function storeAttachment(ownerId: string, scope: AttachmentScope, data: Buffer): MediaRow {
  const conn = mediaDb();
  return conn.transaction(() => {
    deleteWhere("kind = 'attachment' AND linked_at IS NULL AND created_at < ?", Date.now() - UNLINKED_TTL_MS);
    assertStorage(ownerId, data.length);
    // content-addressed: identical uploads share one blob
    const sha256 = createHash("sha256").update(data).digest("hex");
    const now = Date.now();
    conn.prepare("INSERT OR IGNORE INTO blobs (sha256, size, data, created_at) VALUES (?, ?, ?, ?)").run(sha256, data.length, data, now);
    const row: MediaRow = {
      id: randomBytes(18).toString("base64url"),
      owner_id: ownerId,
      kind: "attachment",
      access: scope.access,
      scope_id: scope.scopeId,
      mime: "application/octet-stream",
      size: data.length,
      sha256,
      created_at: now,
      linked_at: null,
    };
    conn
      .prepare(
        `INSERT INTO media (id, owner_id, kind, access, scope_id, mime, size, sha256, created_at, linked_at)
         VALUES (@id, @owner_id, @kind, @access, @scope_id, @mime, @size, @sha256, @created_at, @linked_at)`
      )
      .run(row);
    return row;
  })();
}

/** Checks that these uploads are the sender's own, for this conversation, and not sent yet. */
export function checkAttachments(ownerId: string, ids: string[], scope: AttachmentScope) {
  for (const id of ids) {
    const m = getMedia(id);
    if (!m || m.owner_id !== ownerId || m.kind !== "attachment" || m.access !== scope.access || m.scope_id !== scope.scopeId || m.linked_at) {
      throw new HttpError(400, "An attachment is missing or belongs elsewhere: upload it again");
    }
  }
}

export function linkAttachments(ids: string[]) {
  const stmt = mediaDb().prepare("UPDATE media SET linked_at = ? WHERE id = ? AND linked_at IS NULL");
  const now = Date.now();
  mediaDb().transaction(() => ids.forEach((id) => stmt.run(now, id)))();
}
