// X3DH key agreement (Signal spec, https://signal.org/docs/specifications/x3dh/),
// with X25519 for DH and Ed25519 for signatures.
//
// WebCrypto has no XEdDSA, so an identity is two keys: an Ed25519 signing key and
// an X25519 DH key whose public half is signed by the first. Both are part of
// the identity (and of the safety number).

import { b64, concat, encodeParts, type Bytes, u32, unb64, utf8 } from "./encoding.ts";
import {
  dh,
  generateDH,
  generateSigning,
  hkdf,
  publicJwk,
  rawPublic,
  sign,
  verify,
  type KeyPair,
  type PrivateJwk,
  type PublicJwk,
} from "./primitives.ts";

export const PROTOCOL = "CtrlEsc-E2EE-v1";

/** An account's public identity, as published in the key directory. */
export type IdentityPublic = { sig: PublicJwk; dh: PublicJwk; dhSig: string };
/** The private halves. Shared by all of an account's devices (backed up encrypted). */
export type IdentityPrivate = { sig: PrivateJwk; dh: PrivateJwk };
export type Identity = { pub: IdentityPublic; priv: IdentityPrivate };

export type SignedPreKey = { id: number; key: PublicJwk; sig: string };
export type OneTimePreKey = { id: number; key: PublicJwk };

/** What a sender fetches to open a session with one device. */
export type DeviceBundle = { deviceId: string; spk: SignedPreKey; opk?: OneTimePreKey | null };

/** Sent with every message until the responder answers: lets them run X3DH too. */
export type X3DHHeader = { ik: IdentityPublic; ek: PublicJwk; spkId: number; opkId?: number | null };

const identityStatement = (dhKey: PublicJwk) => encodeParts(PROTOCOL, "identity-dh", rawPublic(dhKey));
const preKeyStatement = (userId: string, deviceId: string, id: number, key: PublicJwk) =>
  encodeParts(PROTOCOL, "signed-prekey", userId, deviceId, u32(id), rawPublic(key));

export async function generateIdentity(): Promise<Identity> {
  const sigPair = await generateSigning();
  const dhPair = await generateDH();
  const dhSig = await sign(sigPair.priv, identityStatement(dhPair.pub));
  return { pub: { sig: sigPair.pub, dh: dhPair.pub, dhSig: b64(dhSig) }, priv: { sig: sigPair.priv, dh: dhPair.priv } };
}

/** Validates the shape of a published identity and that its DH key is signed by its signing key. */
export async function checkIdentity(raw: unknown): Promise<IdentityPublic> {
  const i = raw as Partial<IdentityPublic> | null;
  if (!i || typeof i !== "object" || typeof i.dhSig !== "string") throw new Error("Malformed identity");
  const id: IdentityPublic = { sig: publicJwk(i.sig, "Ed25519"), dh: publicJwk(i.dh, "X25519"), dhSig: i.dhSig };
  if (!(await verify(id.sig, unb64(id.dhSig), identityStatement(id.dh)))) throw new Error("Identity signature doesn't verify");
  return id;
}

export async function signPreKey(identity: IdentityPrivate, userId: string, deviceId: string, id: number, key: PublicJwk): Promise<SignedPreKey> {
  return { id, key, sig: b64(await sign(identity.sig, preKeyStatement(userId, deviceId, id, key))) };
}

/** Checks a signed prekey's signature (binding it to that user and device). */
export async function checkSignedPreKey(identity: IdentityPublic, userId: string, deviceId: string, raw: unknown): Promise<SignedPreKey> {
  const s = raw as Partial<SignedPreKey> | null;
  if (!s || typeof s !== "object" || !Number.isSafeInteger(s.id) || typeof s.sig !== "string") throw new Error("Malformed signed prekey");
  const spk: SignedPreKey = { id: s.id!, key: publicJwk(s.key, "X25519"), sig: s.sig };
  if (!(await verify(identity.sig, unb64(spk.sig), preKeyStatement(userId, deviceId, spk.id, spk.key)))) {
    throw new Error("Signed prekey signature doesn't verify");
  }
  return spk;
}

/** Associated data for every message of a session: both identities and both device addresses. */
export function sessionAD(
  initiator: { userId: string; deviceId: string; ik: IdentityPublic },
  responder: { userId: string; deviceId: string; ik: IdentityPublic }
): Bytes {
  const enc = (p: typeof initiator) => [p.userId, p.deviceId, rawPublic(p.ik.sig), rawPublic(p.ik.dh)];
  return encodeParts(PROTOCOL, "ad", ...enc(initiator), ...enc(responder));
}

// X25519 variant of the X3DH KDF: 32 0xFF bytes before the DH outputs, zero salt.
async function kdf(dhs: Bytes[]): Promise<Bytes> {
  const F = new Uint8Array(32).fill(0xff);
  return hkdf(concat(F, ...dhs), new Uint8Array(32) as Bytes, utf8(`${PROTOCOL} X3DH`), 32);
}

export type InitiatorResult = {
  sk: Bytes;
  ad: Bytes;
  header: X3DHHeader;
  /** The responder's signed prekey: the first ratchet public key. */
  remoteRatchetKey: PublicJwk;
};

/**
 * Alice's side: DH1 = DH(IKa, SPKb), DH2 = DH(EKa, IKb), DH3 = DH(EKa, SPKb), DH4 = DH(EKa, OPKb).
 * Verifies Bob's identity and signed prekey first; the ephemeral key is forgotten afterwards.
 */
export async function initiate(
  me: { userId: string; deviceId: string; identity: Identity },
  them: { userId: string; identity: IdentityPublic; bundle: DeviceBundle }
): Promise<InitiatorResult> {
  const ik = await checkIdentity(them.identity);
  const spk = await checkSignedPreKey(ik, them.userId, them.bundle.deviceId, them.bundle.spk);
  const opk = them.bundle.opk ? { id: them.bundle.opk.id, key: publicJwk(them.bundle.opk.key, "X25519") } : null;
  const ek: KeyPair = await generateDH();
  const parts = [
    await dh(me.identity.priv.dh, spk.key),
    await dh(ek.priv, ik.dh),
    await dh(ek.priv, spk.key),
    ...(opk ? [await dh(ek.priv, opk.key)] : []),
  ];
  const sk = await kdf(parts);
  parts.forEach((p) => p.fill(0));
  return {
    sk,
    ad: sessionAD(
      { userId: me.userId, deviceId: me.deviceId, ik: me.identity.pub },
      { userId: them.userId, deviceId: them.bundle.deviceId, ik }
    ),
    header: { ik: me.identity.pub, ek: ek.pub, spkId: spk.id, opkId: opk?.id ?? null },
    remoteRatchetKey: spk.key,
  };
}

/** Bob's side, from Alice's X3DH header and his own prekeys. The caller then deletes the one-time prekey. */
export async function respond(
  me: { userId: string; deviceId: string; identity: Identity; spk: KeyPair; opk: KeyPair | null },
  them: { userId: string; deviceId: string; header: X3DHHeader }
): Promise<{ sk: Bytes; ad: Bytes }> {
  const ik = await checkIdentity(them.header.ik);
  const ek = publicJwk(them.header.ek, "X25519");
  if ((them.header.opkId ?? null) !== null && !me.opk) throw new Error("One-time prekey already used or unknown");
  const parts = [
    await dh(me.spk.priv, ik.dh),
    await dh(me.identity.priv.dh, ek),
    await dh(me.spk.priv, ek),
    ...(me.opk ? [await dh(me.opk.priv, ek)] : []),
  ];
  const sk = await kdf(parts);
  parts.forEach((p) => p.fill(0));
  return {
    sk,
    ad: sessionAD(
      { userId: them.userId, deviceId: them.deviceId, ik },
      { userId: me.userId, deviceId: me.deviceId, ik: me.identity.pub }
    ),
  };
}
