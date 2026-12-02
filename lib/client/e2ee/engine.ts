"use client";
// The browser side of end-to-end encryption: one engine per signed-in account.
//
//   master key -- random, 256 bits; wrapped under the password (Argon2id) on the server
//     |- identity  -> seals the identity private keys (shared by the account's devices)
//     |- archive   -> wraps each message's content key: history for every device
//     |- keyring   -> seals the pinned / verified identities of contacts
//     `- local     -> seals this device's prekeys and Double Ratchet sessions in IndexedDB
//
// While signed in, this device keeps the master key in IndexedDB encrypted under a
// non-extractable AES key (so a reload doesn't ask for the password). Signing out
// deletes both: what stays on disk is only readable with the password again.
//
// All state changes (sessions, prekeys) happen under a Web Lock, so several tabs
// of the same browser never race on the same ratchet.

import { ApiError, api } from "@/lib/client/api";
import { checkKeyBackup, unwrapMasterKey, wrapMasterKey, type KeyBackup } from "@/lib/e2ee/backup";
import {
  deriveSubkey,
  dmConversation,
  envelopeAAD,
  envelopeContent,
  keyFromEnvelope,
  openAccountCopy,
  openJson,
  openPayload,
  sealForAccount,
  sealJson,
  sealPayload,
  teamConversation,
  unwrapFromArchive,
  wrapForArchive,
  type Context,
  type MessagePayload,
} from "@/lib/e2ee/content";
import { b64, b64url, type Bytes, unb64 } from "@/lib/e2ee/encoding";
import { aesGcmDecrypt, aesGcmEncrypt, importAesKey, randomBytes } from "@/lib/e2ee/primitives";
import { identityFingerprint, safetyNumber } from "@/lib/e2ee/safety";
import {
  addPreKeys,
  consumePreKey,
  decryptFromDevice,
  encryptToDevice,
  newDevice,
  rotateSignedPreKey,
  SPK_ROTATE_MS,
  type DeviceSecrets,
  type Envelope,
  type SessionRecord,
} from "@/lib/e2ee/sessions";
import { checkIdentity, generateIdentity, type Identity, type IdentityPrivate, type IdentityPublic } from "@/lib/e2ee/x3dh";
import type { ChatMessage, DeviceInfo, InboxEnvelope, KeyDirectoryEntry, TeamMessage } from "@/lib/types";
import { idbDelete, idbDeletePrefix, idbGet, idbKeys, idbSet } from "./idb";
import { translate } from "@/lib/i18n";

const PREKEY_BATCH = 50;
const PREKEY_LOW = 25;

type Account = {
  identity: IdentityPublic;
  keyBackup: KeyBackup;
  identityBackup: string;
  keyring: string | null;
  keyringVersion: number;
};

/** What this account knows about other people's identities (trust on first use, then verification). */
export type Contact = {
  fp: string;
  verified: boolean;
  firstSeen: number;
  /** Their identity changed since we first saw it (until acknowledged). */
  changedAt?: number;
  /** It changed while it was marked verified: sending stays blocked until acknowledged. */
  wasVerified?: boolean;
};
type Keyring = { v: 1; contacts: Record<string, Contact> };

export type MessageState =
  | { status: "ok"; payload: MessagePayload }
  | { status: "pending" }
  | { status: "unavailable" }
  | { status: "failed"; reason: string }
  /** Deleted by its sender: nothing left to decrypt (never produced by the engine itself). */
  | { status: "deleted" };

export type Target = { kind: "dm"; peerId: string } | { kind: "team"; teamId: string };

export class IdentityChangedError extends Error {
  constructor(public userId: string) {
    super(translate("errors.codeChanged"));
  }
}

const isNetworkError = (err: unknown) => err instanceof ApiError && (err.status === 0 || err.status >= 500 || err.status === 429);

/** A readable name for this browser, shown in the device list. */
function deviceLabel(): string {
  const ua = navigator.userAgent;
  const browser = /Edg\//.test(ua) ? "Edge" : /OPR\//.test(ua) ? "Opera" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "Browser";
  const os = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS" : /Mac OS X/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
  return os ? `${browser} on ${os}` : browser;
}

/** Runs `fn` while holding this account's cross-tab lock. */
function withLock<T>(userId: string, fn: () => Promise<T>): Promise<T> {
  const locks = (navigator as Navigator & { locks?: LockManager }).locks;
  if (!locks) return fn();
  return locks.request(`messenger-e2ee:${userId}`, fn) as Promise<T>;
}

export class E2EEEngine {
  deviceId: string | null = null;
  private keyring: Keyring = { v: 1, contacts: {} };
  private keyringVersion = 0;
  private cache = new Map<string, MessageState>();
  private listeners = new Set<() => void>();
  private identities = new Map<string, { at: number; identity: Promise<IdentityPublic> }>();
  /** Messages we have no archived key for yet: maybe in this device's inbox, maybe archived by another device. */
  private missing = new Map<string, { kind: "dm" | "team"; id: number; ctx: Context; iv: string; ciphertext: string }>();
  /** Archive copies of messages opened from account copies, waiting to be stored (batched). */
  private toArchive: { kind: "dm" | "team"; messageId: number; wrapped: string }[] = [];
  private archiveTimer: ReturnType<typeof setTimeout> | null = null;
  private opening = new Set<string>();
  private inboxRun: Promise<void> | null = null;
  private inboxAgain = false;
  private decryptedListeners = new Set<(items: { kind: "dm" | "team"; id: number; senderId: string; payload: MessagePayload }[]) => void>();

  private constructor(
    readonly userId: string,
    private master: Bytes,
    readonly identity: Identity,
    private archiveKey: CryptoKey,
    private localKey: CryptoKey,
    private keyringKey: CryptoKey
  ) {}

  // =====================================================================
  // opening
  // =====================================================================

  private static async fetchAccount(): Promise<Account | null> {
    return (await api<{ account: Account | null }>("/api/e2ee/account")).account;
  }

  private static async build(userId: string, master: Bytes, account: Account): Promise<E2EEEngine> {
    const identityKey = await deriveSubkey(master, "identity");
    const priv = await openJson<IdentityPrivate>(identityKey, `identity:${userId}`, account.identityBackup);
    const pub = await checkIdentity(account.identity);
    const [archiveKey, localKey, keyringKey] = await Promise.all(
      (["archive", "local", "keyring"] as const).map(async (p) => importAesKey(await deriveSubkey(master, p)))
    );
    const engine = new E2EEEngine(userId, master, { pub, priv }, archiveKey, localKey, keyringKey);
    await engine.loadKeyring(account);
    return engine;
  }

  /** Reopens with the master key this device kept (no password needed). Null if there's none, or it's stale. */
  static async resume(userId: string): Promise<E2EEEngine | null> {
    const dk = await idbGet<CryptoKey>(`${userId}/dk`);
    const sealed = await idbGet<{ iv: string; ct: string }>(`${userId}/mk`);
    if (!dk || !sealed) return null;
    let master: Bytes;
    try {
      master = await aesGcmDecrypt(dk, unb64(sealed.iv), unb64(sealed.ct), new TextEncoder().encode(userId) as Bytes);
    } catch {
      await E2EEEngine.forgetDeviceUnlock(userId);
      return null;
    }
    const account = await E2EEEngine.fetchAccount();
    if (!account) return null;
    try {
      return await E2EEEngine.build(userId, master, account);
    } catch {
      // the keys were reset from another device: this master key is no longer the account's
      await E2EEEngine.forgetDeviceUnlock(userId);
      return null;
    }
  }

  /**
   * Opens with the password: sets encryption up the first time, otherwise unwraps
   * the master key (throws WrongPasswordError if this password doesn't wrap it,
   * e.g. after an administrator reset).
   */
  static async unlock(userId: string, password: string): Promise<E2EEEngine> {
    let account = await E2EEEngine.fetchAccount();
    let master: Bytes;
    if (!account) {
      master = randomBytes(32);
      try {
        account = await E2EEEngine.publishNewIdentity(userId, master, password, false);
      } catch (err) {
        // another tab set it up at the same moment
        if (!(err instanceof ApiError && err.code === "ACCOUNT_EXISTS")) throw err;
        account = (await E2EEEngine.fetchAccount())!;
        master = await unwrapMasterKey(checkKeyBackup(account.keyBackup), password, userId);
      }
    } else {
      master = await unwrapMasterKey(checkKeyBackup(account.keyBackup), password, userId);
    }
    await E2EEEngine.rememberOnDevice(userId, master);
    return E2EEEngine.build(userId, master, account);
  }

  /** After an administrator reset: the old password unwraps the keys, which get re-wrapped under the current one. */
  static async recover(userId: string, oldPassword: string, currentPassword: string): Promise<E2EEEngine> {
    const account = await E2EEEngine.fetchAccount();
    if (!account) throw new Error(translate("errors.noKeys"));
    const master = await unwrapMasterKey(checkKeyBackup(account.keyBackup), oldPassword, userId);
    const keyBackup = await wrapMasterKey(master, currentPassword, userId);
    await api("/api/e2ee/account", { method: "PATCH", body: { password: currentPassword, keyBackup } });
    await E2EEEngine.rememberOnDevice(userId, master);
    return E2EEEngine.build(userId, master, { ...account, keyBackup });
  }

  /** New identity and master key. History and every device's sessions are lost; contacts see a new safety number. */
  static async reset(userId: string, password: string): Promise<E2EEEngine> {
    const master = randomBytes(32);
    const account = await E2EEEngine.publishNewIdentity(userId, master, password, true);
    await idbDeletePrefix(`${userId}/`);
    await E2EEEngine.rememberOnDevice(userId, master);
    return E2EEEngine.build(userId, master, account);
  }

  private static async publishNewIdentity(userId: string, master: Bytes, password: string, reset: boolean): Promise<Account> {
    const identity = await generateIdentity();
    const keyBackup = await wrapMasterKey(master, password, userId);
    const identityBackup = await sealJson(await deriveSubkey(master, "identity"), `identity:${userId}`, identity.priv);
    const res = await api<{ account: Account }>("/api/e2ee/account", {
      body: { password, identity: identity.pub, keyBackup, identityBackup, reset },
    });
    return res.account;
  }

  private static async rememberOnDevice(userId: string, master: Bytes) {
    const dk = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const iv = randomBytes(12);
    const ct = await aesGcmEncrypt(dk, iv, master, new TextEncoder().encode(userId) as Bytes);
    await idbSet(`${userId}/dk`, dk);
    await idbSet(`${userId}/mk`, { iv: b64(iv), ct: b64(ct) });
  }

  /** Signing out: this device forgets the master key. Its sealed sessions stay, readable again after the next sign-in. */
  static async forgetDeviceUnlock(userId: string) {
    await Promise.all([idbDelete(`${userId}/dk`), idbDelete(`${userId}/mk`)]).catch(() => {});
  }

  /** The master key wrapped under a new password (sent along with the password change). */
  rewrap(newPassword: string): Promise<KeyBackup> {
    return wrapMasterKey(this.master, newPassword, this.userId);
  }

  // =====================================================================
  // this device's sealed state (IndexedDB)
  // =====================================================================

  private async loadLocal<T>(name: string): Promise<T | null> {
    const sealed = await idbGet<string>(`${this.userId}/${name}`);
    if (!sealed) return null;
    try {
      return await openJson<T>(this.localKey, `${this.userId}/${name}`, sealed);
    } catch {
      return null; // sealed under an older master key (keys were reset)
    }
  }

  private async saveLocal(name: string, value: unknown) {
    await idbSet(`${this.userId}/${name}`, await sealJson(this.localKey, `${this.userId}/${name}`, value));
  }

  private sessionName = (userId: string, deviceId: string) => `s/${userId}/${deviceId}`;

  // =====================================================================
  // device registration and prekeys
  // =====================================================================

  /** Makes sure this browser is a registered device with enough prekeys. */
  async ensureDevice(): Promise<void> {
    await withLock(this.userId, async () => {
      const secrets = await this.loadLocal<DeviceSecrets>("device");
      const { devices } = await api<{ devices: DeviceInfo[] }>("/api/e2ee/devices");
      const known = secrets && devices.find((d) => d.id === secrets.deviceId);
      if (!secrets || !known) return this.registerDevice();
      this.deviceId = secrets.deviceId;
      await this.maintainPreKeys(secrets, known.preKeys);
    });
  }

  private async registerDevice() {
    // a new device starts with no sessions
    for (const key of await idbKeys(`${this.userId}/s/`)) await idbDelete(key);
    const deviceId = b64url(randomBytes(16));
    const { secrets, spk, preKeys } = await newDevice(this.identity, this.userId, deviceId, PREKEY_BATCH);
    await this.saveLocal("device", secrets);
    await api("/api/e2ee/devices", { body: { id: deviceId, label: deviceLabel(), spk, preKeys }, quiet: true });
    this.deviceId = deviceId;
  }

  private async maintainPreKeys(secrets: DeviceSecrets, onServer: number) {
    const body: Record<string, unknown> = {};
    if (Date.now() - secrets.spk.createdAt > SPK_ROTATE_MS) body.spk = await rotateSignedPreKey(secrets, this.identity);
    if (onServer < PREKEY_LOW) body.preKeys = await addPreKeys(secrets, PREKEY_BATCH);
    if (!Object.keys(body).length) return;
    // save first: a prekey the server hands out must always have its private half here
    await this.saveLocal("device", secrets);
    await api(`/api/e2ee/devices/${secrets.deviceId}`, { method: "PATCH", body, quiet: true });
  }

  // =====================================================================
  // contacts' identities: trust on first use, verification, changes
  // =====================================================================

  private async loadKeyring(account: Pick<Account, "keyring" | "keyringVersion">) {
    this.keyringVersion = account.keyringVersion;
    this.keyring = account.keyring
      ? await openJson<Keyring>(this.keyringKey, `keyring:${this.userId}`, account.keyring).catch(() => ({ v: 1 as const, contacts: {} }))
      : { v: 1, contacts: {} };
  }

  /** Saves the keyring; if another device changed it meanwhile, merges theirs in and tries again. */
  private async saveKeyring(change: (k: Keyring) => void) {
    change(this.keyring);
    this.emit();
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const sealed = await sealJson(this.keyringKey, `keyring:${this.userId}`, this.keyring);
        const { version } = await api<{ version: number }>("/api/e2ee/keyring", { method: "PUT", body: { keyring: sealed, version: this.keyringVersion } });
        this.keyringVersion = version;
        return;
      } catch (err) {
        if (!(err instanceof ApiError && err.code === "KEYRING_CHANGED")) return;
        const account = await E2EEEngine.fetchAccount();
        if (!account) return;
        await this.loadKeyring(account);
        change(this.keyring);
        this.emit();
      }
    }
  }

  contact(userId: string): Contact | null {
    return this.keyring.contacts[userId] ?? null;
  }

  /** The identity the key directory publishes for a user (cached for a minute). */
  directoryIdentity(userId: string): Promise<IdentityPublic> {
    const hit = this.identities.get(userId);
    if (hit && Date.now() - hit.at < 60_000) return hit.identity;
    const identity = api<{ identity: unknown }>(`/api/e2ee/keys/${encodeURIComponent(userId)}?identity=1`).then((r) => checkIdentity(r.identity));
    identity.catch(() => this.identities.delete(userId));
    this.identities.set(userId, { at: Date.now(), identity });
    return identity;
  }

  /** Records `identity` for `userId`: pinned the first time, flagged if it differs from the pinned one. */
  private async observe(userId: string, identity: IdentityPublic) {
    if (userId === this.userId) return;
    const fp = await identityFingerprint(identity);
    const known = this.keyring.contacts[userId];
    if (known?.fp === fp) return;
    await this.saveKeyring((k) => {
      k.contacts[userId] = known
        ? { fp, verified: false, firstSeen: known.firstSeen, changedAt: Date.now(), wasVerified: known.verified || known.wasVerified }
        : { fp, verified: false, firstSeen: Date.now() };
    });
  }

  async setVerified(userId: string, verified: boolean) {
    const identity = await this.directoryIdentity(userId);
    const fp = await identityFingerprint(identity);
    await this.saveKeyring((k) => {
      const c = k.contacts[userId];
      k.contacts[userId] = { fp, verified, firstSeen: c?.firstSeen ?? Date.now() };
    });
  }

  async acknowledgeChange(userId: string) {
    await this.saveKeyring((k) => {
      const c = k.contacts[userId];
      if (c) k.contacts[userId] = { fp: c.fp, verified: c.verified, firstSeen: c.firstSeen };
    });
  }

  /** The 60-digit safety number with someone, from the identity the directory publishes for them. */
  async safetyNumber(userId: string) {
    const identity = await this.directoryIdentity(userId);
    await this.observe(userId, identity);
    const sn = await safetyNumber({ userId: this.userId, identity: this.identity.pub }, { userId, identity });
    return { ...sn, fingerprint: await identityFingerprint(identity) };
  }

  async ownFingerprint() {
    return identityFingerprint(this.identity.pub);
  }

  // =====================================================================
  // reading messages
  // =====================================================================

  onChange(fn: () => void) {
    this.listeners.add(fn);
    return () => void this.listeners.delete(fn);
  }
  private emit() {
    this.listeners.forEach((fn) => fn());
  }

  /** Called with messages this device just decrypted from its inbox (for notifications). */
  onDecrypted(fn: (items: { kind: "dm" | "team"; id: number; senderId: string; payload: MessagePayload }[]) => void) {
    this.decryptedListeners.add(fn);
    return () => void this.decryptedListeners.delete(fn);
  }

  private static key = (kind: "dm" | "team", id: number) => `${kind}:${id}`;

  static contextOf(kind: "dm", m: ChatMessage): Context;
  static contextOf(kind: "team", m: TeamMessage): Context;
  static contextOf(kind: "dm" | "team", m: ChatMessage | TeamMessage): Context {
    const conversation =
      kind === "dm" ? dmConversation(m.senderId!, (m as ChatMessage).recipientId) : teamConversation((m as TeamMessage).teamId);
    return { conversation, senderId: m.senderId!, clientId: m.e2ee!.clientId };
  }

  /** The decrypted state of a stored message (starts decrypting it if needed). */
  state(kind: "dm" | "team", m: ChatMessage | TeamMessage): MessageState {
    const key = E2EEEngine.key(kind, m.id);
    const hit = this.cache.get(key);
    if (hit && hit.status !== "pending") return hit;
    // first sight, or still pending but this copy now carries our archived key
    if (!hit || (m.e2ee?.wrappedKey && !this.opening.has(key))) {
      const pending: MessageState = hit ?? { status: "pending" };
      this.cache.set(key, pending);
      void this.openStored(kind, m);
      return pending;
    }
    return hit;
  }

  private async openStored(kind: "dm" | "team", m: ChatMessage | TeamMessage) {
    const key = E2EEEngine.key(kind, m.id);
    const e = m.e2ee!;
    const ctx = kind === "dm" ? E2EEEngine.contextOf("dm", m as ChatMessage) : E2EEEngine.contextOf("team", m as TeamMessage);
    if (e.wrappedKey) return this.openWithWrapped(kind, m.id, e.iv, e.ciphertext, e.wrappedKey, ctx);
    if (e.sealedKey) return this.openWithAccountCopy(kind, m.id, e.iv, e.ciphertext, e.sealedKey, ctx);
    // not archived for us yet: our inbox may hold its envelope, or another of our devices may archive it
    this.missing.set(key, { kind, id: m.id, ctx, iv: e.iv, ciphertext: e.ciphertext });
    this.scheduleInbox();
  }

  /**
   * Opens a message from the copy its sender sealed to this account (it was sent
   * before this device existed, or while it was away), then archives it like an
   * envelope would have been, which also deletes the account copy on the server.
   */
  private async openWithAccountCopy(kind: "dm" | "team", id: number, iv: string, ciphertext: string, sealed: string, ctx: Context) {
    const key = E2EEEngine.key(kind, id);
    this.opening.add(key);
    try {
      const sender = await this.directoryIdentity(ctx.senderId);
      await this.observe(ctx.senderId, sender);
      const k = await openAccountCopy(sealed, ciphertext, ctx, { userId: this.userId, identity: this.identity }, sender);
      this.cache.set(key, { status: "ok", payload: await openPayload(k, iv, ciphertext, ctx) });
      this.queueArchive({ kind, messageId: id, wrapped: await wrapForArchive(this.archiveKey, k, ctx) });
    } catch (err) {
      if (isNetworkError(err)) {
        // couldn't fetch the sender's keys: stays pending, the next inbox run tries again
        this.missing.set(key, { kind, id, ctx, iv, ciphertext });
        this.opening.delete(key);
        return;
      }
      this.cache.set(key, { status: "failed", reason: translate("errors.undecryptable") });
    } finally {
      this.opening.delete(key);
    }
    this.missing.delete(key);
    this.emit();
  }

  private queueArchive(entry: { kind: "dm" | "team"; messageId: number; wrapped: string }) {
    this.toArchive.push(entry);
    this.archiveTimer ??= setTimeout(() => {
      this.archiveTimer = null;
      const archive = this.toArchive.splice(0, 500);
      const send = async () => {
        if (!this.deviceId) await this.ensureDevice();
        await api("/api/e2ee/inbox", { body: { device: this.deviceId, ids: [], archive }, quiet: true });
      };
      // if it fails, the account copy simply stays on the server and is opened again next time
      send().catch(() => {});
    }, 300);
  }

  private async openWithWrapped(kind: "dm" | "team", id: number, iv: string, ciphertext: string, wrapped: string, ctx: Context) {
    const key = E2EEEngine.key(kind, id);
    this.opening.add(key);
    try {
      const k = await unwrapFromArchive(this.archiveKey, wrapped, ctx);
      this.cache.set(key, { status: "ok", payload: await openPayload(k, iv, ciphertext, ctx) });
    } catch {
      this.cache.set(key, { status: "failed", reason: translate("errors.undecryptable") });
    } finally {
      this.opening.delete(key);
    }
    this.missing.delete(key);
    this.emit();
  }

  /** Like state(), but waits (up to `timeoutMs`) until the message is decrypted or known unreadable. */
  async settle(kind: "dm" | "team", m: ChatMessage | TeamMessage, timeoutMs = 20_000): Promise<MessageState> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const s = this.state(kind, m);
      if (s.status !== "pending" || Date.now() > deadline) return s;
      await new Promise<void>((resolve) => {
        const done = () => {
          off();
          clearTimeout(timer);
          resolve();
        };
        const off = this.onChange(done);
        const timer = setTimeout(done, 300);
      });
    }
  }

  /** Drops a deleted message's decrypted content from memory. */
  forget(kind: "dm" | "team", id: number) {
    const key = E2EEEngine.key(kind, id);
    this.cache.delete(key);
    this.missing.delete(key);
    this.emit();
  }

  /** Remembers a message's content (we sent it, or just opened its envelope). */
  private remember(kind: "dm" | "team", id: number, payload: MessagePayload) {
    this.cache.set(E2EEEngine.key(kind, id), { status: "ok", payload });
    this.missing.delete(E2EEEngine.key(kind, id));
  }

  // =====================================================================
  // the inbox: envelopes waiting for this device
  // =====================================================================

  /** Processes the inbox soon (coalesces bursts of events). */
  scheduleInbox() {
    if (this.inboxRun) {
      this.inboxAgain = true;
      return;
    }
    this.inboxRun = (async () => {
      let ok = true;
      do {
        this.inboxAgain = false;
        try {
          await this.processInbox();
        } catch {
          ok = false; // network trouble: the next event or reconnect retries
        }
      } while (this.inboxAgain);
      // what's still missing wasn't in our inbox: maybe another device archived it, otherwise we can't have it
      await this.fetchMissingFromArchive(ok).catch(() => {});
    })().finally(() => {
      this.inboxRun = null;
    });
  }

  private async processInbox() {
    if (!this.deviceId) await this.ensureDevice();
    const opened: { kind: "dm" | "team"; id: number; senderId: string; payload: MessagePayload }[] = [];
    await withLock(this.userId, async () => {
      for (let page = 0; page < 10; page++) {
        let res: { envelopes: InboxEnvelope[]; preKeys: number };
        try {
          res = await api(`/api/e2ee/inbox?device=${this.deviceId}`);
        } catch (err) {
          if (err instanceof ApiError && err.code === "UNKNOWN_DEVICE") {
            // this device was removed (from another device, or after a long absence): start over as a new one
            await this.registerDevice();
            return;
          }
          throw err;
        }
        const secrets = await this.loadLocal<DeviceSecrets>("device");
        if (!secrets) {
          await this.registerDevice();
          return;
        }
        if (!res.envelopes.length) {
          await this.maintainPreKeys(secrets, res.preKeys);
          return;
        }

        const sessions = new Map<string, SessionRecord | null>();
        const dirty = new Set<string>();
        const ack: number[] = [];
        const archive: { kind: "dm" | "team"; messageId: number; wrapped: string }[] = [];
        let deviceDirty = false;

        for (const env of res.envelopes) {
          const ctx: Context = { conversation: env.conversation, senderId: env.senderId, clientId: env.clientId };
          const name = this.sessionName(env.senderId, env.senderDevice);
          if (!sessions.has(name)) sessions.set(name, await this.loadLocal<SessionRecord>(name));
          try {
            const r = await decryptFromDevice(
              sessions.get(name) ?? null,
              { userId: this.userId, deviceId: this.deviceId!, identity: this.identity, secrets },
              { userId: env.senderId, deviceId: env.senderDevice },
              { header: env.header, body: env.body },
              envelopeAAD(ctx, env.senderDevice, { userId: this.userId, deviceId: this.deviceId! }),
              async (identity) => {
                // the sender's identity must be the one the directory publishes for their account
                const published = await this.directoryIdentity(env.senderId);
                if ((await identityFingerprint(published)) !== (await identityFingerprint(identity))) {
                  throw new Error(translate("errors.identityMismatch"));
                }
                await this.observe(env.senderId, identity);
              }
            );
            const key = await keyFromEnvelope(r.plaintext, env.ciphertext, ctx);
            const payload = await openPayload(key, env.iv, env.ciphertext, ctx);
            archive.push({ kind: env.kind, messageId: env.messageId, wrapped: await wrapForArchive(this.archiveKey, key, ctx) });
            sessions.set(name, r.record);
            dirty.add(name);
            if (r.usedOneTimePreKey !== null) {
              consumePreKey(secrets, r.usedOneTimePreKey);
              deviceDirty = true;
            }
            ack.push(env.id);
            opened.push({ kind: env.kind, id: env.messageId, senderId: env.senderId, payload });
          } catch (err) {
            if (isNetworkError(err)) break; // try this one again later
            // forged, replayed or undecryptable: drop it, say so where it would have shown
            ack.push(env.id);
            this.cache.set(E2EEEngine.key(env.kind, env.messageId), { status: "failed", reason: translate("errors.undecryptableHere") });
          }
        }

        // archive copies + delete envelopes in one request, then save the advanced sessions
        await api("/api/e2ee/inbox", { body: { device: this.deviceId, ids: ack, archive }, quiet: true });
        for (const name of dirty) await this.saveLocal(name, sessions.get(name));
        if (deviceDirty) await this.saveLocal("device", secrets);
        for (const o of opened) this.remember(o.kind, o.id, o.payload);
        if (res.envelopes.length < 200) {
          await this.maintainPreKeys(secrets, res.preKeys);
          break;
        }
      }
    });
    if (opened.length) {
      this.emit();
      this.decryptedListeners.forEach((fn) => fn(opened));
    }
  }

  /**
   * Messages without our archived key, after the inbox was processed: another tab or
   * device may have archived them, or the sender left an account copy. If neither
   * (and the inbox really was empty of them), this account can't read them: sent
   * before it had set up encryption.
   */
  private async fetchMissingFromArchive(inboxDone: boolean) {
    const entries = [...this.missing.values()];
    for (const kind of ["dm", "team"] as const) {
      const ids = entries.filter((m) => m.kind === kind).map((m) => m.id);
      for (let i = 0; i < ids.length; i += 200) {
        const chunk = ids.slice(i, i + 200);
        const { keys, sealed } = await api<{ keys: Record<string, string>; sealed: Record<string, string> }>(
          `/api/e2ee/archive?kind=${kind}&ids=${chunk.join(",")}`
        );
        for (const id of chunk) {
          const key = E2EEEngine.key(kind, id);
          const entry = this.missing.get(key);
          if (!entry) continue;
          if (keys[id]) await this.openWithWrapped(kind, id, entry.iv, entry.ciphertext, keys[id], entry.ctx);
          else if (sealed[id]) await this.openWithAccountCopy(kind, id, entry.iv, entry.ciphertext, sealed[id], entry.ctx);
          else if (inboxDone) {
            this.missing.delete(key);
            this.cache.set(key, { status: "unavailable" });
          }
        }
      }
    }
    this.emit();
  }

  // =====================================================================
  // sending
  // =====================================================================

  /**
   * Encrypts and sends a message. The content is sealed once; its key goes to every
   * device of every recipient over their pairwise Double Ratchet sessions. If the
   * server says the device list changed, the missing envelopes are added and it retries.
   */
  async send(target: Target, payload: MessagePayload, media: string[] = []): Promise<ChatMessage | TeamMessage> {
    if (!this.deviceId) await this.ensureDevice();
    const clientId = b64url(randomBytes(18));
    const ctx: Context = {
      conversation: target.kind === "dm" ? dmConversation(this.userId, target.peerId) : teamConversation(target.teamId),
      senderId: this.userId,
      clientId,
    };
    const sealed = await sealPayload(payload, ctx);
    const inner = envelopeContent(sealed.key, sealed.hash, ctx);
    const archive = await wrapForArchive(this.archiveKey, sealed.key, ctx);
    const query = target.kind === "dm" ? `peer=${encodeURIComponent(target.peerId)}` : "team=1";
    let { devices, accounts } = await api<{ devices: Record<string, string[]>; accounts: string[] }>(`/api/e2ee/recipients?${query}`);
    const envelopes = new Map<string, Envelope>();
    const sealedCopies = new Map<string, string>();

    for (const userId of Object.keys(devices)) {
      const c = this.contact(userId);
      if (c?.changedAt && c.wasVerified) throw new IdentityChangedError(userId);
    }

    for (let attempt = 0; attempt < 4; attempt++) {
      await withLock(this.userId, () => this.encryptFor(devices, envelopes, inner, ctx));
      await this.sealForAccounts(accounts, sealedCopies, sealed.key, sealed.hash, ctx);
      try {
        const url = target.kind === "dm" ? `/api/chat/${encodeURIComponent(target.peerId)}/messages` : "/api/team/chat";
        const { message } = await api<{ message: ChatMessage | TeamMessage }>(url, {
          body: {
            clientId,
            deviceId: this.deviceId,
            iv: sealed.iv,
            ciphertext: sealed.ciphertext,
            archive,
            media,
            envelopes: [...envelopes].map(([device, e]) => ({ device, header: e.header, body: e.body })),
            sealed: Object.fromEntries(sealedCopies),
          },
        });
        this.remember(target.kind, message.id, payload);
        this.emit();
        return message;
      } catch (err) {
        if (err instanceof ApiError && err.code === "DEVICES_CHANGED" && err.data.devices) {
          devices = err.data.devices as Record<string, string[]>;
          accounts = (err.data.accounts as string[] | undefined) ?? accounts;
          continue;
        }
        if (err instanceof ApiError && err.code === "UNKNOWN_DEVICE") {
          await withLock(this.userId, () => this.registerDevice());
          continue;
        }
        throw err;
      }
    }
    throw new Error(translate("errors.devicesUnreachable"));
  }

  /** Seals the content key to each listed account that doesn't have a copy yet; drops copies for accounts no longer listed. */
  private async sealForAccounts(accounts: string[], copies: Map<string, string>, key: Bytes, hash: Bytes, ctx: Context) {
    for (const u of [...copies.keys()]) if (!accounts.includes(u)) copies.delete(u);
    for (const userId of accounts) {
      if (copies.has(userId)) continue;
      const identity = await this.directoryIdentity(userId);
      await this.observe(userId, identity);
      const c = this.contact(userId);
      if (c?.changedAt && c.wasVerified) throw new IdentityChangedError(userId);
      copies.set(userId, await sealForAccount(key, hash, ctx, this.identity.priv, userId, identity));
    }
  }

  /** Adds an envelope for each listed device that doesn't have one yet; drops envelopes for devices no longer listed. */
  private async encryptFor(devices: Record<string, string[]>, envelopes: Map<string, Envelope>, inner: Bytes, ctx: Context) {
    const wanted = new Set(Object.values(devices).flat());
    for (const d of [...envelopes.keys()]) if (!wanted.has(d)) envelopes.delete(d);

    for (const [userId, ids] of Object.entries(devices)) {
      const todo = ids.filter((d) => !envelopes.has(d));
      if (!todo.length) continue;
      // forget sessions with this user's devices that no longer exist
      for (const key of await idbKeys(`${this.userId}/s/${userId}/`)) {
        if (!ids.includes(key.split("/").at(-1)!)) await idbDelete(key);
      }
      const records = new Map<string, SessionRecord | null>();
      for (const d of todo) records.set(d, await this.loadLocal<SessionRecord>(this.sessionName(userId, d)));
      // one directory request for every device we have to open a session with
      const needBundle = todo.filter((d) => !records.get(d)?.active?.cks);
      let directory: KeyDirectoryEntry | null = null;
      if (needBundle.length) {
        directory = await api<KeyDirectoryEntry>(`/api/e2ee/keys/${encodeURIComponent(userId)}?devices=${needBundle.join(",")}`);
        await this.observe(userId, await checkIdentity(directory.identity));
      }
      for (const d of todo) {
        const { record, envelope } = await encryptToDevice(
          records.get(d) ?? null,
          { userId: this.userId, deviceId: this.deviceId!, identity: this.identity },
          { userId, deviceId: d },
          inner,
          envelopeAAD(ctx, this.deviceId!, { userId, deviceId: d }),
          async () => {
            const bundle = directory?.devices.find((b) => b.deviceId === d);
            if (!directory || !bundle) throw new Error(translate("errors.noRecipientKeys"));
            return { identity: directory.identity, bundle };
          }
        );
        await this.saveLocal(this.sessionName(userId, d), record);
        envelopes.set(d, envelope);
      }
    }
  }
}

export { identityFingerprint };
