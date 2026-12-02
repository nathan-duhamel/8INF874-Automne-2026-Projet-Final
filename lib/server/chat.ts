import "server-only";
import { db, normalizeCode } from "./db";
import { ARCHIVE_COLUMNS, archiveJoin, encryptedFields, identityOf, parseEncryptedSend, requireAllDevices, storeEnvelopes } from "./e2ee";
import { HttpError } from "./http";
import { checkAttachments, conversationKey, deleteMedia, linkAttachments } from "./media";
import { isOnline, publish } from "./realtime";
import { assertStorage, messageBytes } from "./storage";
import type { ChatMessage, Conversation, PublicUser } from "@/lib/types";

const PAGE_SIZE = 50;

type MessageRow = {
  id: number;
  sender_id: string;
  recipient_id: string;
  body: string;
  created_at: number;
  client_id: string | null;
  sender_device: string | null;
  iv: string | null;
  ciphertext: string | null;
  /** the viewer's archive entry for the content key (joined in) */
  wrapped?: string | null;
  key_sealed?: number | null;
  deleted_at?: number | null;
};

const toMessage = (r: MessageRow): ChatMessage => ({
  id: r.id,
  senderId: r.sender_id,
  recipientId: r.recipient_id,
  body: r.body,
  createdAt: r.created_at,
  e2ee: encryptedFields(r, r),
  deletedAt: r.deleted_at ?? null,
});

/** Adds the viewer's (@me) archive entry for each message's content key. */
const WITH_KEY = archiveJoin("dm");

/** Finds a user by their public ID or by username. */
export function findUser(query: string): PublicUser | null {
  const q = query.trim();
  if (!q) return null;
  const row = db()
    .prepare("SELECT id, username FROM users WHERE id = ? OR username = ?")
    .get(normalizeCode(q), q.replace(/^@/, "")) as { id: string; username: string } | undefined;
  return row ? { ...row, online: isOnline(row.id) } : null;
}

function requirePeer(me: string, peerId: string): PublicUser {
  if (peerId === me) throw new HttpError(400, "You can't open a chat with yourself");
  const row = db().prepare("SELECT id, username FROM users WHERE id = ?").get(peerId) as
    | { id: string; username: string }
    | undefined;
  if (!row) throw new HttpError(404, "No user with that ID");
  return { ...row, online: isOnline(row.id) };
}

export function listConversations(me: string): Conversation[] {
  const rows = db()
    .prepare(
      `WITH convo AS (
         SELECT peer_id, MAX(id) AS last_id FROM (
           SELECT recipient_id AS peer_id, id FROM messages WHERE sender_id = @me
           UNION ALL
           SELECT sender_id AS peer_id, id FROM messages WHERE recipient_id = @me
         ) GROUP BY peer_id
       )
       SELECT c.peer_id, u.username, m.*, ${ARCHIVE_COLUMNS},
              (SELECT COUNT(*) FROM messages x
                WHERE x.sender_id = c.peer_id AND x.recipient_id = @me
                  AND x.id > COALESCE((SELECT last_read_id FROM chat_reads r
                                        WHERE r.user_id = @me AND r.peer_id = c.peer_id), 0)
              ) AS unread
         FROM convo c
         JOIN messages m ON m.id = c.last_id
         JOIN users u ON u.id = c.peer_id
         ${WITH_KEY}
        ORDER BY c.last_id DESC
        LIMIT 100`
    )
    .all({ me }) as (MessageRow & { peer_id: string; username: string; unread: number })[];

  return rows.map((r) => ({
    peer: { id: r.peer_id, username: r.username, online: isOnline(r.peer_id) },
    lastMessage: toMessage(r),
    unread: r.unread,
  }));
}

export function getMessages(
  me: string,
  peerId: string,
  opts: { before?: number; after?: number }
): { peer: PublicUser; messages: ChatMessage[]; hasMore: boolean; peerLastRead: number } {
  const peer = requirePeer(me, peerId);
  const conn = db();
  const pair = `((m.sender_id = @me AND m.recipient_id = @peer) OR (m.sender_id = @peer AND m.recipient_id = @me))`;
  const select = `SELECT m.*, ${ARCHIVE_COLUMNS} FROM messages m ${WITH_KEY}`;

  let rows: MessageRow[];
  let hasMore = false;
  if (opts.after !== undefined) {
    // catch-up after a reconnect: everything newer than what the client has
    rows = conn
      .prepare(`${select} WHERE ${pair} AND m.id > @after ORDER BY m.id ASC LIMIT 500`)
      .all({ me, peer: peerId, after: opts.after }) as MessageRow[];
  } else {
    rows = conn
      .prepare(`${select} WHERE ${pair} AND m.id < @before ORDER BY m.id DESC LIMIT @limit`)
      .all({ me, peer: peerId, before: opts.before ?? Number.MAX_SAFE_INTEGER, limit: PAGE_SIZE + 1 }) as MessageRow[];
    hasMore = rows.length > PAGE_SIZE;
    rows = rows.slice(0, PAGE_SIZE).reverse();
  }

  const read = conn
    .prepare("SELECT last_read_id FROM chat_reads WHERE user_id = ? AND peer_id = ?")
    .get(peerId, me) as { last_read_id: number } | undefined;

  return { peer, messages: rows.map(toMessage), hasMore, peerLastRead: read?.last_read_id ?? 0 };
}

/**
 * Stores an end-to-end encrypted message and relays its envelopes. The server only
 * checks the shape, that every one of the peer's devices gets an envelope, and the
 * attachments; it can't read the content.
 */
export function sendMessage(me: { id: string; username: string }, peerId: string, raw: Record<string, unknown>): ChatMessage {
  const peer = requirePeer(me.id, peerId);
  const send = parseEncryptedSend(me.id, raw);
  if (!identityOf(peerId)) {
    throw new HttpError(409, `${peer.username} hasn't set up encrypted messaging yet. They need to sign in once first.`, "NO_DEVICES");
  }
  requireAllDevices([peerId], send);
  const scope = { access: "conversation" as const, scopeId: conversationKey(me.id, peerId) };
  checkAttachments(me.id, send.media, scope);
  assertStorage(me.id, messageBytes(send));

  const conn = db();
  const createdAt = Date.now();
  const id = conn.transaction(() => {
    if (conn.prepare("SELECT 1 FROM messages WHERE sender_id = ? AND client_id = ?").get(me.id, send.clientId)) {
      throw new HttpError(409, "This message was already sent", "DUPLICATE");
    }
    const { lastInsertRowid } = conn
      .prepare(
        `INSERT INTO messages (sender_id, recipient_id, body, created_at, client_id, sender_device, iv, ciphertext, media)
         VALUES (?, ?, '', ?, ?, ?, ?, ?, ?)`
      )
      .run(me.id, peerId, createdAt, send.clientId, send.deviceId, send.iv, send.ciphertext, send.media.length ? JSON.stringify(send.media) : null);
    const id = Number(lastInsertRowid);
    storeEnvelopes("dm", id, me.id, send, createdAt);
    return id;
  })();
  linkAttachments(send.media);

  const row = conn.prepare("SELECT * FROM messages WHERE id = ?").get(id) as MessageRow;
  const forPeer = toMessage(row);
  const forMe = toMessage({ ...row, wrapped: send.archive, key_sealed: 0 });
  publish(peerId, "message", { ...forPeer, senderName: me.username });
  publish(me.id, "message", { ...forMe, senderName: me.username }); // keeps the sender's other tabs and devices in sync
  return forMe;
}

/**
 * Deletes one of the user's own messages for everyone: its content, its keys
 * (archive copies, undelivered envelopes) and its attachments are erased; the row
 * stays as a marker so both sides see "message deleted" in its place.
 */
export function deleteMessage(me: string, peerId: string, id: number): ChatMessage {
  const row = db().prepare("SELECT * FROM messages WHERE id = ?").get(id) as (MessageRow & { media: string | null }) | undefined;
  const inThisChat = row && ((row.sender_id === me && row.recipient_id === peerId) || (row.sender_id === peerId && row.recipient_id === me));
  if (!row || !inThisChat) throw new HttpError(404, "No such message");
  if (row.sender_id !== me) throw new HttpError(403, "You can only delete your own messages");
  if (row.deleted_at) return toMessage(row);
  const deletedAt = Date.now();
  wipeMessage("dm", id, deletedAt);
  removeAttachments(me, row.media);
  for (const user of [row.sender_id, row.recipient_id]) publish(user, "message-deleted", { kind: "dm", id, deletedAt });
  return toMessage(db().prepare("SELECT * FROM messages WHERE id = ?").get(id) as MessageRow);
}

/** Erases everything a message carried, in either table. */
export function wipeMessage(kind: "dm" | "team", id: number, deletedAt: number) {
  const conn = db();
  const table = kind === "dm" ? "messages" : "team_messages";
  conn.transaction(() => {
    conn
      .prepare(`UPDATE ${table} SET body = '', iv = NULL, ciphertext = NULL, media = NULL, sender_device = NULL, deleted_at = ? WHERE id = ?`)
      .run(deletedAt, id);
    conn.prepare("DELETE FROM e2ee_envelopes WHERE kind = ? AND message_id = ?").run(kind, id);
    conn.prepare("DELETE FROM e2ee_archive WHERE kind = ? AND message_id = ?").run(kind, id);
  })();
}

/** Deletes a message's uploaded files (only the sender's own, which they all are). */
export function removeAttachments(ownerId: string, media: string | null) {
  let ids: unknown = [];
  try {
    ids = JSON.parse(media ?? "[]");
  } catch {}
  if (!Array.isArray(ids)) return;
  for (const mediaId of ids) if (typeof mediaId === "string") deleteMedia(mediaId, ownerId);
}

export function markRead(me: string, peerId: string, lastReadId: number) {
  requirePeer(me, peerId);
  // never move the pointer backwards, and never past the newest message we actually received
  const newest = db()
    .prepare("SELECT MAX(id) AS id FROM messages WHERE sender_id = ? AND recipient_id = ?")
    .get(peerId, me) as { id: number | null };
  const target = Math.min(lastReadId, newest.id ?? 0);
  if (target <= 0) return;
  const result = db()
    .prepare(
      `INSERT INTO chat_reads (user_id, peer_id, last_read_id) VALUES (?, ?, ?)
       ON CONFLICT (user_id, peer_id) DO UPDATE SET last_read_id = excluded.last_read_id
        WHERE excluded.last_read_id > chat_reads.last_read_id`
    )
    .run(me, peerId, target);
  if (result.changes === 0) return;
  const event = { readerId: me, peerId, lastReadId: target };
  publish(peerId, "read", event);
  publish(me, "read", event);
}

export function sendTyping(me: string, peerId: string) {
  requirePeer(me, peerId);
  publish(peerId, "typing", { from: me });
}
