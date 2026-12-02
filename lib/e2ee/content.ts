// What a chat message carries, and how it's sealed.
//
// A message's content is encrypted once, under a fresh random content key K.
// K then goes to each recipient device inside its Double Ratchet envelope,
// together with the SHA-256 of the ciphertext (so a recipient can't swap in a
// different ciphertext under the same K for someone else), and the conversation
// and message IDs (so the server can't move an envelope to another message).
//
// History: the sender, and each recipient once they've opened their envelope,
// also store K wrapped under their own archive key (derived from their master key).
// That's what lets a user's other and future devices read past messages. It is
// the agreed trade-off: someone holding the account's password *and* a copy of
// the server's database could read the archive. Envelopes themselves keep the
// ratchet's forward secrecy, and the server deletes them once delivered.
//
// Recipients that had no device yet (or not that device) read it from an account
// copy instead: see "the account copy" below.

import { b64, type Bytes, concat, encodeParts, equalBytes, fromUtf8, isB64, unb64, utf8 } from "./encoding.ts";
import { aesGcmDecrypt, aesGcmEncrypt, dh, generateDH, hkdf, jwkFromRaw, randomBytes, rawPublic, sha256, sign, verify } from "./primitives.ts";
import { PROTOCOL, type Identity, type IdentityPrivate, type IdentityPublic } from "./x3dh.ts";

export const MAX_TEXT_LENGTH = 2000;
export const MAX_ATTACHMENTS = 10;
export const MAX_ATTACHMENT_BYTES = 16 * 1024 * 1024;
/** Upper bound for an encrypted payload as stored (base64): text, attachment keys, waveforms, thumbnails. */
export const MAX_PAYLOAD_B64 = 96 * 1024;

export type AttachmentKind = "image" | "video" | "audio" | "voice" | "file";

export type Attachment = {
  /** The encrypted file's media ID on the server. */
  id: string;
  kind: AttachmentKind;
  name: string;
  mime: string;
  /** Plaintext size in bytes. */
  size: number;
  /** AES-256-GCM key of the file (base64). */
  key: string;
  /** SHA-256 of the encrypted file as stored (base64): checked before decrypting. */
  sha256: string;
  width?: number;
  height?: number;
  /** Seconds (audio, voice, video). */
  duration?: number;
  /** Voice messages: peak levels 0-100. */
  waveform?: number[];
  /** A tiny blurred preview (data: URL), shown while the real image decrypts. */
  thumb?: string;
};

export type MessagePayload = { v: 1; text?: string; attachments?: Attachment[] };

/** Which conversation a message belongs to: "dm:<id>:<id>" (sorted) or "team:<id>". */
export const dmConversation = (a: string, b: string) => `dm:${[a, b].sort().join(":")}`;
export const teamConversation = (teamId: string) => `team:${teamId}`;

// ---------- validation (decrypted content is still untrusted input) ----------

const INLINE_IMAGE = /^image\/(png|jpeg|webp|gif|avif)$/;
const INLINE_VIDEO = /^video\/(mp4|webm|ogg|quicktime)$/;
const INLINE_AUDIO = /^audio\/(mpeg|mp4|aac|ogg|webm|wav|x-wav|flac|x-m4a)$/;

/** The display kind a MIME type is allowed to have. Anything else is shown as a plain file. */
export function kindFor(mime: string, wanted: AttachmentKind): AttachmentKind {
  const base = mime.split(";")[0].trim().toLowerCase();
  if (wanted === "image" && INLINE_IMAGE.test(base)) return "image";
  if (wanted === "video" && INLINE_VIDEO.test(base)) return "video";
  if ((wanted === "audio" || wanted === "voice") && INLINE_AUDIO.test(base)) return wanted;
  return "file";
}

function checkAttachment(raw: unknown): Attachment {
  const a = raw as Record<string, unknown>;
  const num = (v: unknown, max: number) => (typeof v === "number" && Number.isFinite(v) && v >= 0 && v <= max ? v : undefined);
  if (!a || typeof a !== "object") throw new Error("Malformed attachment");
  if (typeof a.id !== "string" || !/^[A-Za-z0-9_-]{24}$/.test(a.id)) throw new Error("Malformed attachment ID");
  if (!isB64(a.key, { len: 32 }) || !isB64(a.sha256, { len: 32 })) throw new Error("Malformed attachment key");
  const mime = typeof a.mime === "string" && /^[\w.+-]+\/[\w.+-]+(;[\w=.\- ]*)?$/.test(a.mime) && a.mime.length <= 100 ? a.mime : "application/octet-stream";
  const kinds: AttachmentKind[] = ["image", "video", "audio", "voice", "file"];
  const wanted = kinds.includes(a.kind as AttachmentKind) ? (a.kind as AttachmentKind) : "file";
  const out: Attachment = {
    id: a.id,
    kind: kindFor(mime, wanted),
    name: (typeof a.name === "string" ? a.name : "file").replace(/[\u0000-\u001f\u007f/\\]/g, "_").slice(0, 200) || "file",
    mime,
    size: num(a.size, MAX_ATTACHMENT_BYTES) ?? 0,
    key: a.key as string,
    sha256: a.sha256 as string,
  };
  const width = num(a.width, 100_000);
  const height = num(a.height, 100_000);
  const duration = num(a.duration, 24 * 3600);
  if (width && height) Object.assign(out, { width: Math.round(width), height: Math.round(height) });
  if (duration !== undefined) out.duration = duration;
  if (Array.isArray(a.waveform)) out.waveform = a.waveform.slice(0, 100).map((v) => Math.max(0, Math.min(100, Math.round(Number(v) || 0))));
  if (typeof a.thumb === "string" && a.thumb.length <= 8000 && /^data:image\/(webp|jpeg|png);base64,[A-Za-z0-9+/]+=*$/.test(a.thumb)) out.thumb = a.thumb;
  return out;
}

export function checkPayload(raw: unknown): MessagePayload {
  const p = raw as Partial<MessagePayload> | null;
  if (!p || typeof p !== "object" || p.v !== 1) throw new Error("Unsupported message format");
  const out: MessagePayload = { v: 1 };
  if (p.text !== undefined) {
    if (typeof p.text !== "string") throw new Error("Malformed text");
    out.text = p.text.slice(0, MAX_TEXT_LENGTH);
  }
  if (p.attachments !== undefined) {
    if (!Array.isArray(p.attachments)) throw new Error("Malformed attachments");
    out.attachments = p.attachments.slice(0, MAX_ATTACHMENTS).map(checkAttachment);
  }
  return out;
}

// ---------- message content ----------

export type Context = { conversation: string; senderId: string; clientId: string };

const contentAAD = (c: Context) => encodeParts(PROTOCOL, "content", c.conversation, c.senderId, c.clientId);
const envelopeAAD = (c: Context, senderDevice: string, recipient: { userId: string; deviceId: string }) =>
  encodeParts(PROTOCOL, "envelope", c.conversation, c.clientId, c.senderId, senderDevice, recipient.userId, recipient.deviceId);

export { envelopeAAD };

export async function sealPayload(payload: MessagePayload, ctx: Context) {
  const key = randomBytes(32);
  const iv = randomBytes(12);
  const ct = await aesGcmEncrypt(key, iv, utf8(JSON.stringify(checkPayload(payload))), contentAAD(ctx));
  return { key, iv: b64(iv), ciphertext: b64(ct), hash: await sha256(ct) };
}

export async function openPayload(key: Bytes, iv: string, ciphertext: string, ctx: Context): Promise<MessagePayload> {
  const pt = await aesGcmDecrypt(key, unb64(iv), unb64(ciphertext), contentAAD(ctx));
  return checkPayload(JSON.parse(fromUtf8(pt)));
}

/** What travels inside each Double Ratchet envelope. */
export type EnvelopeContent = { v: 1; k: string; h: string; c: string; m: string };

export const envelopeContent = (key: Bytes, hash: Bytes, ctx: Context): Bytes =>
  utf8(JSON.stringify({ v: 1, k: b64(key), h: b64(hash), c: ctx.conversation, m: ctx.clientId } satisfies EnvelopeContent));

/** Checks an opened envelope against the message it was delivered with, and returns the content key. */
export async function keyFromEnvelope(plaintext: Bytes, ciphertext: string, ctx: Context): Promise<Bytes> {
  const e = JSON.parse(fromUtf8(plaintext)) as Partial<EnvelopeContent>;
  if (e.v !== 1 || !isB64(e.k, { len: 32 }) || !isB64(e.h, { len: 32 })) throw new Error("Malformed envelope");
  if (e.c !== ctx.conversation || e.m !== ctx.clientId) throw new Error("Envelope belongs to another message");
  if (!equalBytes(unb64(e.h), await sha256(unb64(ciphertext)))) throw new Error("Message content doesn't match its envelope");
  return unb64(e.k);
}

// ---------- the account copy: delivery to devices that weren't there yet ----------
//
// Envelopes only reach the devices a recipient has when the message is sent. So the
// sender also seals K to the recipient's account: ECIES to their identity DH key
// (which all of their devices hold), signed with the sender's identity signing key,
// in the spirit of Signal's sealed sender. Whichever of the recipient's devices
// reads the message first replaces it with an archive copy, so this long-term-key
// copy only exists while the message is still unread.
//
// Layout: base64(ephemeral X25519 public (32) | nonce (12) | AES-GCM(K) (48) | Ed25519 signature (64))

const SEALED_LEN = 32 + 12 + 48 + 64;
const sealedAAD = (ctx: Context, recipientId: string, hash: Bytes) =>
  encodeParts(PROTOCOL, "account-copy", ctx.conversation, ctx.senderId, ctx.clientId, recipientId, hash);
const sealedStatement = (ctx: Context, recipientId: string, hash: Bytes, body: Bytes) =>
  encodeParts(PROTOCOL, "account-copy-sig", ctx.conversation, ctx.senderId, ctx.clientId, recipientId, hash, body);

async function sealedKey(shared: Bytes, eph: Bytes, recipient: IdentityPublic) {
  return hkdf(shared, concat(eph, rawPublic(recipient.dh)), utf8(`${PROTOCOL} account-copy`), 32);
}

/** Seals content key `key` for `recipientId`'s account (any of their devices can open it). */
export async function sealForAccount(
  key: Bytes,
  hash: Bytes,
  ctx: Context,
  sender: IdentityPrivate,
  recipientId: string,
  recipient: IdentityPublic
): Promise<string> {
  const eph = await generateDH();
  const ephRaw = rawPublic(eph.pub);
  const k = await sealedKey(await dh(eph.priv, recipient.dh), ephRaw, recipient);
  const iv = randomBytes(12);
  const body = concat(ephRaw, iv, await aesGcmEncrypt(k, iv, key, sealedAAD(ctx, recipientId, hash)));
  const sig = await sign(sender.sig, sealedStatement(ctx, recipientId, hash, body));
  return b64(concat(body, sig));
}

/**
 * Opens an account copy addressed to `me`: checks the sender's signature (with the
 * identity their account publishes) and that it belongs to this exact ciphertext.
 */
export async function openAccountCopy(
  sealed: string,
  ciphertext: string,
  ctx: Context,
  me: { userId: string; identity: Identity },
  sender: IdentityPublic
): Promise<Bytes> {
  const raw = unb64(sealed);
  if (raw.length !== SEALED_LEN) throw new Error("Malformed account copy");
  const hash = await sha256(unb64(ciphertext));
  const body = raw.slice(0, SEALED_LEN - 64);
  if (!(await verify(sender.sig, raw.slice(SEALED_LEN - 64), sealedStatement(ctx, me.userId, hash, body)))) {
    throw new Error("The account copy isn't signed by the sender");
  }
  const eph = body.slice(0, 32);
  const k = await sealedKey(await dh(me.identity.priv.dh, jwkFromRaw(eph, "X25519")), eph, me.identity.pub);
  return aesGcmDecrypt(k, body.slice(32, 44), body.slice(44), sealedAAD(ctx, me.userId, hash));
}

// ---------- the master key and what it protects ----------

/** Keys derived from an account's 256-bit master key, one per purpose. */
export async function deriveSubkey(master: Bytes, purpose: "archive" | "identity" | "keyring" | "local"): Promise<Bytes> {
  return hkdf(master, new Uint8Array(32) as Bytes, utf8(`${PROTOCOL} master/${purpose}`), 32);
}

const archiveAAD = (ctx: Context) => encodeParts(PROTOCOL, "archive", ctx.conversation, ctx.clientId);

/** A content key wrapped for the history archive: base64(nonce || AES-GCM(K)). */
export async function wrapForArchive(archiveKey: Bytes | CryptoKey, key: Bytes, ctx: Context): Promise<string> {
  const iv = randomBytes(12);
  const ct = await aesGcmEncrypt(archiveKey, iv, key, archiveAAD(ctx));
  return b64(new Uint8Array([...iv, ...ct]));
}

export async function unwrapFromArchive(archiveKey: Bytes | CryptoKey, wrapped: string, ctx: Context): Promise<Bytes> {
  const raw = unb64(wrapped);
  return aesGcmDecrypt(archiveKey, raw.slice(0, 12), raw.slice(12), archiveAAD(ctx));
}

/** Encrypts a small JSON document (identity backup, keyring, local state) under `key`, bound to `label`. */
export async function sealJson(key: Bytes | CryptoKey, label: string, value: unknown): Promise<string> {
  const iv = randomBytes(12);
  const ct = await aesGcmEncrypt(key, iv, utf8(JSON.stringify(value)), encodeParts(PROTOCOL, "json", label));
  return b64(new Uint8Array([...iv, ...ct]));
}

export async function openJson<T>(key: Bytes | CryptoKey, label: string, sealed: string): Promise<T> {
  const raw = unb64(sealed);
  const pt = await aesGcmDecrypt(key, raw.slice(0, 12), raw.slice(12), encodeParts(PROTOCOL, "json", label));
  return JSON.parse(fromUtf8(pt)) as T;
}

// ---------- files ----------

/** Encrypts a file under a fresh key. Stored form: nonce || ciphertext. */
export async function sealFile(data: Bytes) {
  const key = randomBytes(32);
  const iv = randomBytes(12);
  const ct = await aesGcmEncrypt(key, iv, data, encodeParts(PROTOCOL, "file"));
  const blob = new Uint8Array(12 + ct.length) as Bytes;
  blob.set(iv);
  blob.set(ct, 12);
  return { key: b64(key), sha256: b64(await sha256(blob)), blob };
}

export async function openFile(blob: Bytes, key: string, hash: string): Promise<Bytes> {
  if (!equalBytes(await sha256(blob), unb64(hash))) throw new Error("The file was modified");
  return aesGcmDecrypt(unb64(key), blob.slice(0, 12), blob.slice(12), encodeParts(PROTOCOL, "file"));
}
