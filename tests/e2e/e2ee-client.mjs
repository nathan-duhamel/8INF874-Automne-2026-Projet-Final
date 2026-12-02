// A test "device": does in Node what the browser engine (lib/client/e2ee/engine.ts)
// does, with the same protocol code (lib/e2ee), so the suites exercise the real
// server against real end-to-end encrypted traffic.
import { wrapMasterKey, unwrapMasterKey } from "../../lib/e2ee/backup.ts";
import {
  deriveSubkey,
  dmConversation,
  envelopeAAD,
  envelopeContent,
  keyFromEnvelope,
  openAccountCopy,
  openJson,
  openPayload,
  sealFile,
  sealForAccount,
  sealJson,
  sealPayload,
  teamConversation,
  unwrapFromArchive,
  wrapForArchive,
} from "../../lib/e2ee/content.ts";
import { b64url } from "../../lib/e2ee/encoding.ts";
import { randomBytes } from "../../lib/e2ee/primitives.ts";
import { consumePreKey, decryptFromDevice, encryptToDevice, newDevice } from "../../lib/e2ee/sessions.ts";
import { checkIdentity, generateIdentity } from "../../lib/e2ee/x3dh.ts";
import { identityFingerprint } from "../../lib/e2ee/safety.ts";

/** Cheap Argon2id for tests (the browser uses 64 MiB / 3 passes). */
const FAST = { m: 19456, t: 1, p: 1 };

/**
 * Sets up (or opens) `userId`'s encryption account with `password`, and registers a
 * new device for this HTTP client. Returns helpers to send, receive and read history.
 */
export async function secureClient(c, userId, password, { preKeys = 5 } = {}) {
  let r = await c.req("/api/e2ee/account");
  let master, identity;
  if (!r.data.account) {
    master = randomBytes(32);
    identity = await generateIdentity();
    const keyBackup = await wrapMasterKey(master, password, userId, FAST);
    const identityBackup = await sealJson(await deriveSubkey(master, "identity"), `identity:${userId}`, identity.priv);
    r = await c.req("/api/e2ee/account", { password, identity: identity.pub, keyBackup, identityBackup });
    if (r.status !== 201) throw new Error(`account setup failed: ${r.status} ${r.text}`);
  } else {
    const account = r.data.account;
    master = await unwrapMasterKey(account.keyBackup, password, userId);
    const priv = await openJson(await deriveSubkey(master, "identity"), `identity:${userId}`, account.identityBackup);
    identity = { pub: await checkIdentity(account.identity), priv };
  }
  const archiveKey = await deriveSubkey(master, "archive");
  const deviceId = b64url(randomBytes(16));
  const dev = await newDevice(identity, userId, deviceId, preKeys);
  r = await c.req("/api/e2ee/devices", { id: deviceId, label: "test device", spk: dev.spk, preKeys: dev.preKeys });
  if (r.status !== 201) throw new Error(`device registration failed: ${r.status} ${r.text}`);
  const secrets = dev.secrets;
  const sessions = new Map();
  const me = { userId, deviceId, identity };

  const ctxFor = (target, clientId) => ({
    conversation: target.kind === "dm" ? dmConversation(userId, target.peerId) : teamConversation(target.teamId),
    senderId: userId,
    clientId,
  });

  /**
   * Builds the request body of an encrypted message. To test the server: `drop` leaves
   * out some devices' envelopes, `devices` / `accounts` override who it's encrypted for.
   */
  async function buildMessage(target, payload, { drop = [], devices, accounts, clientId = b64url(randomBytes(18)), media = [] } = {}) {
    const ctx = ctxFor(target, clientId);
    const sealed = await sealPayload(payload, ctx);
    const inner = envelopeContent(sealed.key, sealed.hash, ctx);
    if (!devices || !accounts) {
      const q = target.kind === "dm" ? `peer=${target.peerId}` : "team=1";
      const rec = (await c.req(`/api/e2ee/recipients?${q}`)).data;
      devices ??= rec.devices ?? {};
      accounts ??= rec.accounts ?? [];
    }
    const copies = {};
    for (const uid of accounts) {
      const identity = await checkIdentity((await c.req(`/api/e2ee/keys/${uid}?identity=1`)).data.identity);
      copies[uid] = await sealForAccount(sealed.key, sealed.hash, ctx, me.identity.priv, uid, identity);
    }
    const envelopes = [];
    for (const [uid, ids] of Object.entries(devices)) {
      const need = ids.filter((d) => !sessions.get(`${uid}/${d}`)?.active?.cks);
      const dir = need.length ? (await c.req(`/api/e2ee/keys/${uid}?devices=${need.join(",")}`)).data : null;
      for (const d of ids) {
        if (drop.includes(d)) continue;
        const { record, envelope } = await encryptToDevice(
          sessions.get(`${uid}/${d}`) ?? null,
          me,
          { userId: uid, deviceId: d },
          inner,
          envelopeAAD(ctx, deviceId, { userId: uid, deviceId: d }),
          async () => ({ identity: dir.identity, bundle: dir.devices.find((b) => b.deviceId === d) })
        );
        sessions.set(`${uid}/${d}`, record);
        envelopes.push({ device: d, header: envelope.header, body: envelope.body });
      }
    }
    return {
      clientId,
      deviceId,
      iv: sealed.iv,
      ciphertext: sealed.ciphertext,
      archive: await wrapForArchive(archiveKey, sealed.key, ctx),
      envelopes,
      sealed: copies,
      media,
    };
  }

  const url = (target) => (target.kind === "dm" ? `/api/chat/${target.peerId}/messages` : "/api/team/chat");

  return {
    userId,
    deviceId,
    identity,
    master,
    buildMessage,
    /** Encrypts and sends `text` (and attachments). Returns the raw response. */
    async send(target, text, opts = {}) {
      const payload = { v: 1, ...(text ? { text } : {}), ...(opts.attachments ? { attachments: opts.attachments } : {}) };
      const body = await buildMessage(target, payload, { ...opts, media: opts.attachments?.map((a) => a.id) ?? [] });
      return c.req(url(target), body);
    },
    /** Encrypts and uploads a file for `target`; returns the attachment to put in a message. */
    async upload(target, bytes, { name = "file.bin", mime = "application/octet-stream", kind = "file" } = {}) {
      const sealed = await sealFile(bytes);
      const q = target.kind === "dm" ? `peer=${target.peerId}` : "team=1";
      const r = await c.req(`/api/media/attachment?${q}`, Buffer.from(sealed.blob), { contentType: "application/octet-stream" });
      return { r, attachment: r.data.mediaId ? { id: r.data.mediaId, kind, name, mime, size: bytes.length, key: sealed.key, sha256: sealed.sha256 } : null };
    },
    /** Opens every envelope waiting for this device; archives and acknowledges them. */
    async sync() {
      const r = await c.req(`/api/e2ee/inbox?device=${deviceId}`);
      if (r.status !== 200) throw new Error(`inbox: ${r.status} ${r.text}`);
      const out = [];
      const ack = [];
      const archive = [];
      for (const env of r.data.envelopes) {
        const ctx = { conversation: env.conversation, senderId: env.senderId, clientId: env.clientId };
        const name = `${env.senderId}/${env.senderDevice}`;
        try {
          const res = await decryptFromDevice(
            sessions.get(name) ?? null,
            { ...me, secrets },
            { userId: env.senderId, deviceId: env.senderDevice },
            { header: env.header, body: env.body },
            envelopeAAD(ctx, env.senderDevice, { userId, deviceId }),
            async (ik) => {
              const published = (await c.req(`/api/e2ee/keys/${env.senderId}?identity=1`)).data.identity;
              if ((await identityFingerprint(published)) !== (await identityFingerprint(ik))) throw new Error("identity mismatch");
            }
          );
          const key = await keyFromEnvelope(res.plaintext, env.ciphertext, ctx);
          const payload = await openPayload(key, env.iv, env.ciphertext, ctx);
          sessions.set(name, res.record);
          consumePreKey(secrets, res.usedOneTimePreKey);
          archive.push({ kind: env.kind, messageId: env.messageId, wrapped: await wrapForArchive(archiveKey, key, ctx) });
          out.push({ kind: env.kind, messageId: env.messageId, senderId: env.senderId, payload });
        } catch (err) {
          out.push({ kind: env.kind, messageId: env.messageId, senderId: env.senderId, error: String(err?.message ?? err) });
        }
        ack.push(env.id);
      }
      if (ack.length) await c.req("/api/e2ee/inbox", { device: deviceId, ids: ack, archive });
      return out;
    },
    /**
     * Decrypts a stored message from its archived key (history), or from the account
     * copy its sender left (then archives it, as the browser does). Throws if there's neither.
     */
    async open(kind, m) {
      const conversation = kind === "dm" ? dmConversation(m.senderId, m.recipientId) : teamConversation(m.teamId);
      const ctx = { conversation, senderId: m.senderId, clientId: m.e2ee?.clientId };
      if (m.e2ee?.wrappedKey) {
        const key = await unwrapFromArchive(archiveKey, m.e2ee.wrappedKey, ctx);
        return openPayload(key, m.e2ee.iv, m.e2ee.ciphertext, ctx);
      }
      if (!m.e2ee?.sealedKey) throw new Error("no archived key for this message");
      const sender = await checkIdentity((await c.req(`/api/e2ee/keys/${m.senderId}?identity=1`)).data.identity);
      const key = await openAccountCopy(m.e2ee.sealedKey, m.e2ee.ciphertext, ctx, me, sender);
      const payload = await openPayload(key, m.e2ee.iv, m.e2ee.ciphertext, ctx);
      await c.req("/api/e2ee/inbox", { device: deviceId, ids: [], archive: [{ kind, messageId: m.id, wrapped: await wrapForArchive(archiveKey, key, ctx) }] });
      return payload;
    },
  };
}
