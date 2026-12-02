import "server-only";
import type { SessionUser, TeamChatSummary, TeamMessage } from "@/lib/types";
import { db } from "./db";
import { ARCHIVE_COLUMNS, archiveJoin, encryptedFields, parseEncryptedSend, requireAllDevices, storeEnvelopes } from "./e2ee";
import { HttpError } from "./http";
import { checkAttachments, linkAttachments } from "./media";
import { publish } from "./realtime";
import { assertStorage, messageBytes } from "./storage";
import { removeAttachments, wipeMessage } from "./chat";

const PAGE_SIZE = 50;

type Row = {
  id: number;
  team_id: string;
  sender_id: string | null;
  sender_name: string | null;
  kind: "user" | "system";
  body: string;
  created_at: number;
  client_id: string | null;
  sender_device: string | null;
  iv: string | null;
  ciphertext: string | null;
  wrapped?: string | null;
  key_sealed?: number | null;
  deleted_at?: number | null;
  media?: string | null;
};

/** `@me` is the viewer: their archive entry for each message's content key is joined in. */
const SELECT = `SELECT m.*, u.username AS sender_name, ${ARCHIVE_COLUMNS} FROM team_messages m
  LEFT JOIN users u ON u.id = m.sender_id
  ${archiveJoin("team")}`;

const toMessage = (r: Row): TeamMessage => ({
  id: r.id,
  teamId: r.team_id,
  senderId: r.sender_id,
  senderName: r.sender_name,
  kind: r.kind,
  body: r.body,
  createdAt: r.created_at,
  e2ee: encryptedFields(r, r),
  deletedAt: r.deleted_at ?? null,
});

function memberIds(teamId: string): string[] {
  return (db().prepare("SELECT id FROM users WHERE team_id = ?").all(teamId) as { id: string }[]).map((r) => r.id);
}

function insert(teamId: string, senderId: string | null, kind: "user" | "system", body: string): TeamMessage {
  const { lastInsertRowid } = db()
    .prepare("INSERT INTO team_messages (team_id, sender_id, kind, body, created_at) VALUES (?, ?, ?, ?, ?)")
    .run(teamId, senderId, kind, body, Date.now());
  const msg = toMessage(db().prepare(`${SELECT} WHERE m.id = @id`).get({ me: "", id: Number(lastInsertRowid) }) as Row);
  for (const id of memberIds(teamId)) publish(id, "team-message", msg);
  return msg;
}

/** Posts an automatic line to a team's chat ("alice joined the team", ...). */
export function postSystemMessage(teamId: string, body: string) {
  // the team may have just been deleted (last member left) - nothing to post to then
  if (!db().prepare("SELECT 1 FROM teams WHERE id = ?").get(teamId)) return;
  insert(teamId, null, "system", body);
}

function requireTeam(user: SessionUser): { id: string; name: string } {
  if (!user.teamId) throw new HttpError(409, "You're not on a team");
  const team = db().prepare("SELECT id, name FROM teams WHERE id = ?").get(user.teamId) as
    | { id: string; name: string }
    | undefined;
  if (!team) throw new HttpError(409, "You're not on a team");
  return team;
}

export function teamMessages(user: SessionUser, opts: { before?: number; after?: number }) {
  const team = requireTeam(user);
  const conn = db();
  let rows: Row[];
  let hasMore = false;
  if (opts.after !== undefined) {
    rows = conn
      .prepare(`${SELECT} WHERE m.team_id = @team AND m.id > @after ORDER BY m.id ASC LIMIT 500`)
      .all({ me: user.id, team: team.id, after: opts.after }) as Row[];
  } else {
    rows = conn
      .prepare(`${SELECT} WHERE m.team_id = @team AND m.id < @before ORDER BY m.id DESC LIMIT @limit`)
      .all({ me: user.id, team: team.id, before: opts.before ?? Number.MAX_SAFE_INTEGER, limit: PAGE_SIZE + 1 }) as Row[];
    hasMore = rows.length > PAGE_SIZE;
    rows = rows.slice(0, PAGE_SIZE).reverse();
  }
  return { team, messages: rows.map(toMessage), hasMore };
}

/**
 * Stores an end-to-end encrypted team message: one ciphertext, plus an envelope for
 * every device of every other member (pairwise Double Ratchet sessions).
 */
export function sendTeamMessage(user: SessionUser, raw: Record<string, unknown>): TeamMessage {
  const team = requireTeam(user);
  const send = parseEncryptedSend(user.id, raw);
  const others = memberIds(team.id).filter((id) => id !== user.id);
  requireAllDevices(others, send);
  checkAttachments(user.id, send.media, { access: "team", scopeId: team.id });
  assertStorage(user.id, messageBytes(send));

  const conn = db();
  const createdAt = Date.now();
  const id = conn.transaction(() => {
    if (conn.prepare("SELECT 1 FROM team_messages WHERE sender_id = ? AND client_id = ?").get(user.id, send.clientId)) {
      throw new HttpError(409, "This message was already sent", "DUPLICATE");
    }
    const { lastInsertRowid } = conn
      .prepare(
        `INSERT INTO team_messages (team_id, sender_id, kind, body, created_at, client_id, sender_device, iv, ciphertext, media)
         VALUES (?, ?, 'user', '', ?, ?, ?, ?, ?, ?)`
      )
      .run(team.id, user.id, createdAt, send.clientId, send.deviceId, send.iv, send.ciphertext, send.media.length ? JSON.stringify(send.media) : null);
    const id = Number(lastInsertRowid);
    storeEnvelopes("team", id, user.id, send, createdAt);
    return id;
  })();
  linkAttachments(send.media);

  const row = conn.prepare(`${SELECT} WHERE m.id = @id`).get({ me: "", id }) as Row;
  for (const member of others) publish(member, "team-message", toMessage(row));
  const mine = toMessage({ ...row, wrapped: send.archive, key_sealed: 0 });
  publish(user.id, "team-message", mine);
  return mine;
}

/** Deletes one of the user's own team messages for everyone (see deleteMessage in chat.ts). */
export function deleteTeamMessage(user: SessionUser, id: number): TeamMessage {
  const team = requireTeam(user);
  const row = db().prepare("SELECT * FROM team_messages WHERE id = ? AND team_id = ?").get(id, team.id) as Row | undefined;
  if (!row) throw new HttpError(404, "No such message");
  if (row.sender_id !== user.id || row.kind !== "user") throw new HttpError(403, "You can only delete your own messages");
  if (!row.deleted_at) {
    const deletedAt = Date.now();
    wipeMessage("team", id, deletedAt);
    removeAttachments(user.id, row.media ?? null);
    for (const member of memberIds(team.id)) publish(member, "message-deleted", { kind: "team", id, deletedAt });
  }
  return toMessage(db().prepare(`${SELECT} WHERE m.id = @id`).get({ me: user.id, id }) as Row);
}

export function markTeamRead(user: SessionUser, lastId: number) {
  const team = requireTeam(user);
  const newest = db().prepare("SELECT MAX(id) AS id FROM team_messages WHERE team_id = ?").get(team.id) as {
    id: number | null;
  };
  const target = Math.min(lastId, newest.id ?? 0);
  if (target <= 0) return;
  db()
    .prepare(
      `INSERT INTO team_chat_reads (user_id, team_id, last_read_id) VALUES (?, ?, ?)
       ON CONFLICT (user_id, team_id) DO UPDATE SET last_read_id = excluded.last_read_id
        WHERE excluded.last_read_id > team_chat_reads.last_read_id`
    )
    .run(user.id, team.id, target);
}

export function teamTyping(user: SessionUser) {
  const team = requireTeam(user);
  for (const id of memberIds(team.id)) {
    if (id !== user.id) publish(id, "team-typing", { teamId: team.id, from: user.id, name: user.username });
  }
}

/** For the inbox: the team conversation's last line and unread count. */
export function teamChatSummary(user: SessionUser): TeamChatSummary | null {
  if (!user.teamId) return null;
  const conn = db();
  const team = conn.prepare("SELECT id, name FROM teams WHERE id = ?").get(user.teamId) as
    | { id: string; name: string }
    | undefined;
  if (!team) return null;
  const last = conn.prepare(`${SELECT} WHERE m.team_id = @team ORDER BY m.id DESC LIMIT 1`).get({ me: user.id, team: team.id }) as Row | undefined;
  const read = conn
    .prepare("SELECT last_read_id FROM team_chat_reads WHERE user_id = ? AND team_id = ?")
    .get(user.id, team.id) as { last_read_id: number } | undefined;
  // your own messages never count as unread
  const unread = conn
    .prepare(
      `SELECT COUNT(*) AS n FROM team_messages
        WHERE team_id = ? AND id > ? AND (sender_id IS NULL OR sender_id != ?)`
    )
    .get(team.id, read?.last_read_id ?? 0, user.id) as { n: number };
  return { teamId: team.id, teamName: team.name, lastMessage: last ? toMessage(last) : null, unread: unread.n };
}
