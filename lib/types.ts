// Shapes shared by the API routes and the client.

export type SessionUser = {
  id: string;
  username: string;
  teamId: string | null;
  teamName: string | null;
  /** The password was reset from the CLI: nothing else works until the user picks a new one. */
  mustChangePassword: boolean;
};

export type PublicUser = {
  id: string;
  username: string;
  online: boolean;
};

export type TeamMember = PublicUser & {
  isOwner: boolean;
  joinedAt: number;
  lastSeenAt: number | null;
};

export type TeamMessage = {
  id: number;
  teamId: string;
  /** null for system messages */
  senderId: string | null;
  senderName: string | null;
  kind: "user" | "system";
  /** Plain text of system lines. Empty for encrypted messages. */
  body: string;
  createdAt: number;
  /** Encrypted messages only (see lib/e2ee). */
  e2ee: EncryptedFields | null;
  /** Set when the sender deleted it: the content is gone, only this marker stays. */
  deletedAt: number | null;
};

export type TeamChatSummary = {
  teamId: string;
  teamName: string;
  lastMessage: TeamMessage | null;
  unread: number;
};

export type Team = {
  id: string;
  name: string;
  inviteCode: string;
  ownerId: string;
  maxMembers: number;
  members: TeamMember[];
};

export type ChatMessage = {
  id: number;
  senderId: string;
  recipientId: string;
  /** Always empty here (every message is encrypted); kept so the views handle plain text too. */
  body: string;
  createdAt: number;
  e2ee: EncryptedFields | null;
  /** Set when the sender deleted it: the content is gone, only this marker stays. */
  deletedAt: number | null;
};

// ---------- end-to-end encryption (lib/e2ee, lib/server/e2ee.ts) ----------

/** The encrypted part of a message. The server can't read any of it. */
export type EncryptedFields = {
  /** Chosen by the sender; bound into the encryption, so the server can't swap messages around. */
  clientId: string;
  senderDevice: string;
  /** Nonce and AES-256-GCM ciphertext of the content, under its content key. */
  iv: string;
  ciphertext: string;
  /** The viewer's own copy of the content key, wrapped under their archive key (null if they have none yet). */
  wrappedKey: string | null;
  /** Until then: the copy the sender sealed to the viewer's account, which any of their devices can open. */
  sealedKey: string | null;
};

/** One Double Ratchet envelope waiting for one of the viewer's devices, with the message it opens. */
export type InboxEnvelope = {
  id: number;
  kind: "dm" | "team";
  messageId: number;
  senderId: string;
  senderDevice: string;
  conversation: string;
  clientId: string;
  iv: string;
  ciphertext: string;
  createdAt: number;
  header: unknown;
  body: string;
};

/** A user's public keys as the directory publishes them. */
export type KeyDirectoryEntry = {
  userId: string;
  identity: import("@/lib/e2ee/x3dh").IdentityPublic;
  devices: import("@/lib/e2ee/x3dh").DeviceBundle[];
};

export type DeviceInfo = { id: string; label: string | null; createdAt: number; lastSeenAt: number; preKeys: number; spkId: number };

export type Conversation = {
  peer: PublicUser;
  lastMessage: ChatMessage;
  unread: number;
};

/** Everything pushed down the /api/events stream. */
export type ServerEvents = {
  ready: { userId: string };
  message: ChatMessage & { senderName: string };
  typing: { from: string };
  read: { readerId: string; peerId: string; lastReadId: number };
  presence: { userId: string; online: boolean };
  team: { teamId: string | null };
  /** The user's own account changed (e.g. their password, from another device). */
  session: { reason: "updated" | "revoked" };
  "team-message": TeamMessage;
  "team-typing": { teamId: string; from: string; name: string };
  /** A user's encryption devices or identity changed: re-check before encrypting for them. */
  "e2ee-devices": { userId: string };
  /** A message was deleted by its sender (the row stays as a "deleted" marker). */
  "message-deleted": { kind: "dm" | "team"; id: number; deletedAt: number };
};
