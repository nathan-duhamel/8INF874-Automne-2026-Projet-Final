import "server-only";
import { db, normalizeCode, randomCode } from "./db";
import { HttpError } from "./http";
import { isOnline, publish } from "./realtime";
import { postSystemMessage } from "./team-chat";
import type { Team } from "@/lib/types";

export const MAX_TEAM_MEMBERS = 6;
const TEAM_NAME_RE = /^[\p{L}\p{N} _.'-]{3,32}$/u;

type TeamRow = { id: string; name: string; invite_code: string; owner_id: string };

function teamIdOf(userId: string): string | null {
  const row = db().prepare("SELECT team_id FROM users WHERE id = ?").get(userId) as
    | { team_id: string | null }
    | undefined;
  return row?.team_id ?? null;
}

function memberIds(teamId: string): string[] {
  return (db().prepare("SELECT id FROM users WHERE team_id = ?").all(teamId) as { id: string }[]).map(
    (r) => r.id
  );
}

/** Tells every current member (plus anyone who just left) to refresh their team view. */
function notify(teamId: string | null, extraUserIds: string[] = []) {
  const ids = new Set([...(teamId ? memberIds(teamId) : []), ...extraUserIds]);
  for (const id of ids) publish(id, "team", { teamId: teamIdOf(id) });
}

function loadTeam(teamId: string): (Team & { createdAt: number }) | null {
  const conn = db();
  const team = conn.prepare("SELECT * FROM teams WHERE id = ?").get(teamId) as
    | (TeamRow & { created_at: number })
    | undefined;
  if (!team) return null;
  const members = conn
    .prepare("SELECT id, username, team_joined_at, last_seen_at FROM users WHERE team_id = ? ORDER BY team_joined_at")
    .all(teamId) as { id: string; username: string; team_joined_at: number; last_seen_at: number | null }[];
  return {
    id: team.id,
    name: team.name,
    inviteCode: team.invite_code,
    ownerId: team.owner_id,
    maxMembers: MAX_TEAM_MEMBERS,
    createdAt: team.created_at,
    members: members.map((m) => ({
      id: m.id,
      username: m.username,
      online: isOnline(m.id),
      isOwner: m.id === team.owner_id,
      joinedAt: m.team_joined_at,
      lastSeenAt: m.last_seen_at,
    })),
  };
}

export function getTeamForUser(userId: string): Team | null {
  const teamId = teamIdOf(userId);
  if (!teamId) return null;
  const { createdAt: _, ...team } = loadTeam(teamId)!;
  return team;
}

function usernameOf(userId: string): string {
  return (db().prepare("SELECT username FROM users WHERE id = ?").get(userId) as { username: string } | undefined)?.username ?? "someone";
}

function normalizeTeamName(rawName: string): string {
  const name = rawName.trim().replace(/\s+/g, " ");
  if (!TEAM_NAME_RE.test(name)) {
    throw new HttpError(400, "Team name must be 3-32 characters (letters, numbers, spaces, _ . ' -)");
  }
  return name;
}

export function createTeam(userId: string, rawName: string): Team {
  const name = normalizeTeamName(rawName);
  const conn = db();
  conn.transaction(() => {
    if (teamIdOf(userId)) throw new HttpError(409, "Leave your current team first");
    if (conn.prepare("SELECT 1 FROM teams WHERE name = ?").get(name)) {
      throw new HttpError(409, "A team with that name already exists");
    }
    const id = randomCode(10);
    const now = Date.now();
    conn
      .prepare("INSERT INTO teams (id, name, invite_code, owner_id, created_at) VALUES (?, ?, ?, ?, ?)")
      .run(id, name, randomCode(8), userId, now);
    conn.prepare("UPDATE users SET team_id = ?, team_joined_at = ? WHERE id = ?").run(id, now, userId);
    return id;
  })();
  postSystemMessage(teamIdOf(userId)!, `${usernameOf(userId)} created the team`);
  return getTeamForUser(userId)!;
}

export function joinTeam(userId: string, rawCode: string): Team {
  const code = normalizeCode(rawCode);
  const conn = db();
  const teamId = conn.transaction(() => {
    if (teamIdOf(userId)) throw new HttpError(409, "Leave your current team first");
    const team = conn.prepare("SELECT id FROM teams WHERE invite_code = ?").get(code) as
      | { id: string }
      | undefined;
    if (!team) throw new HttpError(404, "No team uses that invite code");
    if (memberIds(team.id).length >= MAX_TEAM_MEMBERS) {
      throw new HttpError(409, `That team is full (${MAX_TEAM_MEMBERS} members max)`);
    }
    conn
      .prepare("UPDATE users SET team_id = ?, team_joined_at = ? WHERE id = ?")
      .run(team.id, Date.now(), userId);
    return team.id;
  })();
  postSystemMessage(teamId, `${usernameOf(userId)} joined the team`);
  notify(teamId);
  return getTeamForUser(userId)!;
}

/** Removes a user from their team. If the owner leaves, ownership passes to the
 *  longest-standing member; the last one out deletes the team. */
function removeMember(teamId: string, userId: string): { newOwnerId: string | null } {
  const conn = db();
  conn.prepare("UPDATE users SET team_id = NULL, team_joined_at = NULL WHERE id = ?").run(userId);
  const team = conn.prepare("SELECT owner_id FROM teams WHERE id = ?").get(teamId) as { owner_id: string };
  const next = conn
    .prepare("SELECT id FROM users WHERE team_id = ? ORDER BY team_joined_at LIMIT 1")
    .get(teamId) as { id: string } | undefined;
  if (!next) {
    conn.prepare("DELETE FROM teams WHERE id = ?").run(teamId);
  } else if (team.owner_id === userId) {
    conn.prepare("UPDATE teams SET owner_id = ? WHERE id = ?").run(next.id, teamId);
    return { newOwnerId: next.id };
  }
  return { newOwnerId: null };
}

/** Removes a member and tells the rest of the team, in its chat. */
function removeAndAnnounce(teamId: string, userId: string, how: "left" | "removed") {
  const name = usernameOf(userId);
  const { newOwnerId } = db().transaction(() => removeMember(teamId, userId))();
  postSystemMessage(teamId, how === "left" ? `${name} left the team` : `${name} was removed from the team`);
  if (newOwnerId) postSystemMessage(teamId, `${usernameOf(newOwnerId)} is now the team owner`);
}

export function leaveTeam(userId: string) {
  const teamId = teamIdOf(userId);
  if (!teamId) throw new HttpError(409, "You're not in a team");
  removeAndAnnounce(teamId, userId, "left");
  notify(teamId, [userId]);
}

export function kickMember(ownerId: string, memberId: string) {
  const conn = db();
  const teamId = teamIdOf(ownerId);
  if (!teamId) throw new HttpError(409, "You're not in a team");
  conn.transaction(() => {
    const team = conn.prepare("SELECT owner_id FROM teams WHERE id = ?").get(teamId) as { owner_id: string };
    if (team.owner_id !== ownerId) throw new HttpError(403, "Only the team owner can remove members");
    if (memberId === ownerId) throw new HttpError(400, "Use 'leave team' to remove yourself");
    if (teamIdOf(memberId) !== teamId) throw new HttpError(404, "That user isn't on your team");
  })();
  removeAndAnnounce(teamId, memberId, "removed");
  notify(teamId, [memberId]);
}

export function regenerateInvite(userId: string): Team {
  const conn = db();
  const teamId = teamIdOf(userId);
  if (!teamId) throw new HttpError(409, "You're not in a team");
  const team = conn.prepare("SELECT owner_id FROM teams WHERE id = ?").get(teamId) as { owner_id: string };
  if (team.owner_id !== userId) throw new HttpError(403, "Only the team owner can reset the invite code");
  conn.prepare("UPDATE teams SET invite_code = ? WHERE id = ?").run(randomCode(8), teamId);
  notify(teamId);
  return getTeamForUser(userId)!;
}
