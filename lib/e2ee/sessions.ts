// Per-device sessions: X3DH to open one, the Double Ratchet to use it.
//
// Every device talks to every other device over its own pairwise session (a
// "device" is one browser profile signed in to an account). A message to a group
// or to someone with several devices is encrypted once per device.
//
// Two devices can start a session with each other at the same moment, so each
// remote device keeps an active session plus a few previous ones; whichever one a
// message decrypts under becomes the active one, and both sides converge.

import type { Bytes } from "./encoding.ts";
import { generateDH, type KeyPair } from "./primitives.ts";
import {
  checkHeader,
  initInitiator,
  initResponder,
  ratchetDecrypt,
  ratchetEncrypt,
  type Header,
  type RatchetState,
} from "./ratchet.ts";
import { identityFingerprint } from "./safety.ts";
import {
  checkIdentity,
  initiate,
  respond,
  signPreKey,
  type DeviceBundle,
  type Identity,
  type IdentityPublic,
  type SignedPreKey,
} from "./x3dh.ts";

const MAX_PREVIOUS_SESSIONS = 4;
/** A retired signed prekey stays usable this long, for prekey messages still in flight. */
export const OLD_SPK_GRACE_MS = 30 * 24 * 3600_000;
/** How often a device replaces its signed prekey. */
export const SPK_ROTATE_MS = 7 * 24 * 3600_000;

export type SessionRecord = {
  active: RatchetState | null;
  previous: RatchetState[];
  /** Fingerprint of the remote identity the sessions were opened with. */
  identity: string | null;
};

export const emptyRecord = (): SessionRecord => ({ active: null, previous: [], identity: null });

/** One device's own secrets: its prekeys. (The identity is the account's, shared by its devices.) */
export type DeviceSecrets = {
  v: 1;
  userId: string;
  deviceId: string;
  spk: { id: number; pair: KeyPair; createdAt: number };
  oldSpks: { id: number; pair: KeyPair; retiredAt: number }[];
  opks: Record<string, KeyPair>;
  nextOpkId: number;
};

export type Envelope = { header: Header; body: string };

// ---------- device prekeys ----------

export async function newDevice(identity: Identity, userId: string, deviceId: string, preKeyCount: number) {
  const pair = await generateDH();
  const secrets: DeviceSecrets = {
    v: 1,
    userId,
    deviceId,
    spk: { id: 1, pair, createdAt: Date.now() },
    oldSpks: [],
    opks: {},
    nextOpkId: 1,
  };
  const spk = await signPreKey(identity.priv, userId, deviceId, 1, pair.pub);
  const preKeys = await addPreKeys(secrets, preKeyCount);
  return { secrets, spk, preKeys };
}

/** Generates `count` one-time prekeys; returns their public halves to upload. */
export async function addPreKeys(secrets: DeviceSecrets, count: number) {
  const out: { id: number; key: KeyPair["pub"] }[] = [];
  for (let i = 0; i < count; i++) {
    const id = secrets.nextOpkId++;
    const pair = await generateDH();
    secrets.opks[id] = pair;
    out.push({ id, key: pair.pub });
  }
  return out;
}

/** Replaces the signed prekey; the old one is kept for a while for messages already on their way. */
export async function rotateSignedPreKey(secrets: DeviceSecrets, identity: Identity): Promise<SignedPreKey> {
  const now = Date.now();
  secrets.oldSpks = [{ id: secrets.spk.id, pair: secrets.spk.pair, retiredAt: now }, ...secrets.oldSpks].filter(
    (k) => now - k.retiredAt < OLD_SPK_GRACE_MS
  );
  const id = secrets.spk.id + 1;
  const pair = await generateDH();
  secrets.spk = { id, pair, createdAt: now };
  return signPreKey(identity.priv, secrets.userId, secrets.deviceId, id, pair.pub);
}

// ---------- sending ----------

/**
 * Encrypts for one remote device, opening a session with X3DH first if there isn't one.
 * `fetchBundle` is only called when a session has to be opened; it must return
 * an identity the caller has checked against what it trusts for that user.
 */
export async function encryptToDevice(
  record: SessionRecord | null,
  me: { userId: string; deviceId: string; identity: Identity },
  them: { userId: string; deviceId: string },
  plaintext: Bytes,
  extraAD: Bytes,
  fetchBundle: () => Promise<{ identity: IdentityPublic; bundle: DeviceBundle }>
): Promise<{ record: SessionRecord; envelope: Envelope }> {
  const rec = record ? { ...record, previous: [...record.previous] } : emptyRecord();
  if (!rec.active?.cks) {
    const { identity, bundle } = await fetchBundle();
    if (bundle.deviceId !== them.deviceId) throw new Error("Bundle is for another device");
    const x = await initiate(me, { userId: them.userId, identity, bundle });
    const fresh = await initInitiator({ sk: x.sk, ad: x.ad, remoteRatchetKey: x.remoteRatchetKey, pending: x.header });
    x.sk.fill(0);
    if (rec.active) rec.previous = [rec.active, ...rec.previous].slice(0, MAX_PREVIOUS_SESSIONS);
    rec.active = fresh;
    rec.identity = await identityFingerprint(identity);
  }
  const { state, header, body } = await ratchetEncrypt(rec.active!, plaintext, extraAD);
  rec.active = state;
  return { record: rec, envelope: { header, body } };
}

// ---------- receiving ----------

export type DecryptResult = {
  record: SessionRecord;
  plaintext: Bytes;
  /** A one-time prekey this message used up: delete its private half. */
  usedOneTimePreKey: number | null;
  /** Set when this message opened a new session: the sender's identity (already checked by `trustIdentity`). */
  newSessionIdentity: IdentityPublic | null;
};

export async function decryptFromDevice(
  record: SessionRecord | null,
  me: { userId: string; deviceId: string; identity: Identity; secrets: DeviceSecrets },
  them: { userId: string; deviceId: string },
  envelope: { header: unknown; body: string },
  extraAD: Bytes,
  /** Throws if this identity isn't the one the directory publishes for the sender (or the one pinned for them). */
  trustIdentity: (identity: IdentityPublic) => Promise<void>
): Promise<DecryptResult> {
  const header = checkHeader(envelope.header);
  const rec: SessionRecord = record ? { ...record, previous: [...record.previous] } : emptyRecord();
  const candidates = [rec.active, ...rec.previous].filter((s): s is RatchetState => !!s);

  const promote = (used: RatchetState, next: RatchetState) => {
    const rest = candidates.filter((s) => s !== used);
    rec.active = next;
    rec.previous = rest.slice(0, MAX_PREVIOUS_SESSIONS);
  };

  if (header.x3dh) {
    // a prekey message: either for a session we already opened from it, or a new one
    const known = candidates.find((s) => s.baseKey === header.x3dh!.ek.x);
    if (known) {
      const { state, plaintext } = await ratchetDecrypt(known, header, envelope.body, extraAD);
      promote(known, state);
      return { record: rec, plaintext, usedOneTimePreKey: null, newSessionIdentity: null };
    }
    const ik = await checkIdentity(header.x3dh.ik);
    await trustIdentity(ik);
    const spk =
      me.secrets.spk.id === header.x3dh.spkId
        ? me.secrets.spk.pair
        : me.secrets.oldSpks.find((k) => k.id === header.x3dh!.spkId)?.pair;
    if (!spk) throw new Error("Unknown signed prekey");
    const opkId = header.x3dh.opkId ?? null;
    const opk = opkId !== null ? me.secrets.opks[opkId] ?? null : null;
    const { sk, ad } = await respond({ ...me, spk, opk }, { userId: them.userId, deviceId: them.deviceId, header: header.x3dh });
    const fresh = initResponder({ sk, ad, spk, baseKey: header.x3dh.ek.x });
    sk.fill(0);
    const { state, plaintext } = await ratchetDecrypt(fresh, header, envelope.body, extraAD);
    rec.previous = candidates.slice(0, MAX_PREVIOUS_SESSIONS);
    rec.active = state;
    rec.identity = await identityFingerprint(ik);
    return { record: rec, plaintext, usedOneTimePreKey: opkId, newSessionIdentity: ik };
  }

  let lastError: unknown = new Error("No session with this device");
  for (const s of candidates) {
    try {
      const { state, plaintext } = await ratchetDecrypt(s, header, envelope.body, extraAD);
      promote(s, state);
      return { record: rec, plaintext, usedOneTimePreKey: null, newSessionIdentity: null };
    } catch (err) {
      lastError = err;
    }
  }
  throw lastError;
}

/** Deletes a used one-time prekey's private half (it must never serve twice). */
export function consumePreKey(secrets: DeviceSecrets, id: number | null) {
  // keys are JWK strings: dropping them is as close to erasing as JavaScript allows
  if (id !== null) delete secrets.opks[id];
}
