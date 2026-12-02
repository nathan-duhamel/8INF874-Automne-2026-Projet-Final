// Double Ratchet (Signal spec, https://signal.org/docs/specifications/doubleratchet/).
//
// - DH ratchet: a fresh X25519 pair every time the direction of the conversation
//   changes, mixed into the root key: post-compromise security.
// - Symmetric ratchet: HMAC-SHA-256 chain, one key per message, forgotten after
//   use: forward secrecy.
// - Out-of-order messages: keys of skipped messages are kept, bounded in number.
// - Replays: a message whose key was already used (and deleted) can't be decrypted again.
//
// State is plain JSON (keys as JWK, secrets as base64) so it can be encrypted and
// stored. Every operation works on a copy and only returns the new state when it
// succeeded: a forged or replayed message never changes the session.

import { b64, bytes, type Bytes, encodeParts, unb64, unb64url, utf8, wipe } from "./encoding.ts";
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  dh,
  generateDH,
  hkdf,
  hmacSha256,
  publicJwk,
  type KeyPair,
  type PublicJwk,
} from "./primitives.ts";
import { PROTOCOL, type X3DHHeader } from "./x3dh.ts";

/** Most message keys skipped in one chain (messages lost or delayed). */
export const MAX_SKIP = 1000;
/** Most skipped keys kept in total; the oldest are dropped first. */
export const MAX_SKIPPED_TOTAL = 2000;

export type RatchetState = {
  v: 1;
  /** Associated data from X3DH (both identities and device addresses). */
  ad: string;
  rk: string;
  dhs: KeyPair;
  dhr: PublicJwk | null;
  cks: string | null;
  ckr: string | null;
  ns: number;
  nr: number;
  pn: number;
  /** [`${ratchetKey}:${n}`, messageKey], oldest first. */
  skipped: [string, string][];
  /** Initiator only: the X3DH header, sent with every message until the other side replies. */
  pending: X3DHHeader | null;
  /** The X3DH ephemeral key that started this session: identifies it. */
  baseKey: string;
};

export type Header = { dh: string; pn: number; n: number; x3dh?: X3DHHeader | null };

const ZERO32 = () => bytes(32);
const info = (label: string) => utf8(`${PROTOCOL} ${label}`);
const clone = (s: RatchetState): RatchetState => JSON.parse(JSON.stringify(s));

async function kdfRK(rk: Bytes, dhOut: Bytes): Promise<{ rk: Bytes; ck: Bytes }> {
  const out = await hkdf(dhOut, rk, info("Ratchet"), 64);
  return { rk: out.slice(0, 32), ck: out.slice(32) };
}

async function kdfCK(ck: Bytes): Promise<{ ck: Bytes; mk: Bytes }> {
  const [mk, next] = await Promise.all([hmacSha256(ck, Uint8Array.of(0x01) as Bytes), hmacSha256(ck, Uint8Array.of(0x02) as Bytes)]);
  return { ck: next, mk };
}

/** Message key -> AES key and nonce. The nonce is derived, never reused: each message key is used once. */
async function messageKeys(mk: Bytes): Promise<{ key: Bytes; iv: Bytes }> {
  const out = await hkdf(mk, ZERO32(), info("MessageKeys"), 44);
  return { key: out.slice(0, 32), iv: out.slice(32) };
}

/** The header as authenticated bytes: the same values always encode the same way. */
function encodeHeader(h: Header): Bytes {
  const x = h.x3dh;
  return encodeParts(
    "header",
    h.dh,
    String(h.pn),
    String(h.n),
    ...(x ? [x.ik.sig.x, x.ik.dh.x, x.ik.dhSig, x.ek.x, String(x.spkId), String(x.opkId ?? "")] : [])
  );
}

export function checkHeader(raw: unknown): Header {
  const h = raw as Partial<Header> | null;
  const count = (n: unknown) => Number.isSafeInteger(n) && (n as number) >= 0 && (n as number) < 2 ** 31;
  if (!h || typeof h !== "object" || typeof h.dh !== "string" || !count(h.pn) || !count(h.n)) throw new Error("Malformed header");
  if (unb64url(h.dh).length !== 32) throw new Error("Malformed ratchet key");
  return { dh: h.dh, pn: h.pn!, n: h.n!, x3dh: h.x3dh ?? null };
}

const aad = (s: RatchetState, h: Header, extra: Bytes) => encodeParts(unb64(s.ad), encodeHeader(h), extra);

export async function initInitiator(opts: { sk: Bytes; ad: Bytes; remoteRatchetKey: PublicJwk; pending: X3DHHeader }): Promise<RatchetState> {
  const dhs = await generateDH();
  const { rk, ck } = await kdfRK(opts.sk, await dh(dhs.priv, opts.remoteRatchetKey));
  return {
    v: 1,
    ad: b64(opts.ad),
    rk: b64(rk),
    dhs,
    dhr: opts.remoteRatchetKey,
    cks: b64(ck),
    ckr: null,
    ns: 0,
    nr: 0,
    pn: 0,
    skipped: [],
    pending: opts.pending,
    baseKey: opts.pending.ek.x,
  };
}

/** The responder's first ratchet key pair is their signed prekey. */
export function initResponder(opts: { sk: Bytes; ad: Bytes; spk: KeyPair; baseKey: string }): RatchetState {
  return {
    v: 1,
    ad: b64(opts.ad),
    rk: b64(opts.sk),
    dhs: opts.spk,
    dhr: null,
    cks: null,
    ckr: null,
    ns: 0,
    nr: 0,
    pn: 0,
    skipped: [],
    pending: null,
    baseKey: opts.baseKey,
  };
}

export async function ratchetEncrypt(
  state: RatchetState,
  plaintext: Bytes,
  extraAD: Bytes
): Promise<{ state: RatchetState; header: Header; body: string }> {
  const s = clone(state);
  if (!s.cks) throw new Error("This session can't send yet");
  const { ck, mk } = await kdfCK(unb64(s.cks));
  s.cks = b64(ck);
  const header: Header = { dh: s.dhs.pub.x, pn: s.pn, n: s.ns, ...(s.pending ? { x3dh: s.pending } : {}) };
  s.ns += 1;
  const { key, iv } = await messageKeys(mk);
  const body = await aesGcmEncrypt(key, iv, plaintext, aad(s, header, extraAD));
  wipe(mk, key, ck);
  return { state: s, header, body: b64(body) };
}

async function skipMessageKeys(s: RatchetState, until: number) {
  if (!s.ckr) return;
  if (until - s.nr > MAX_SKIP) throw new Error("Too many skipped messages");
  let ck = unb64(s.ckr);
  while (s.nr < until) {
    const next = await kdfCK(ck);
    s.skipped.push([`${s.dhr!.x}:${s.nr}`, b64(next.mk)]);
    ck = next.ck;
    s.nr += 1;
  }
  s.ckr = b64(ck);
  if (s.skipped.length > MAX_SKIPPED_TOTAL) s.skipped.splice(0, s.skipped.length - MAX_SKIPPED_TOTAL);
}

async function dhRatchet(s: RatchetState, h: Header) {
  s.pn = s.ns;
  s.ns = 0;
  s.nr = 0;
  s.dhr = publicJwk({ kty: "OKP", crv: "X25519", x: h.dh }, "X25519");
  const recv = await kdfRK(unb64(s.rk), await dh(s.dhs.priv, s.dhr));
  s.ckr = b64(recv.ck);
  s.dhs = await generateDH();
  const send = await kdfRK(recv.rk, await dh(s.dhs.priv, s.dhr));
  s.rk = b64(send.rk);
  s.cks = b64(send.ck);
}

async function open(s: RatchetState, mk: Bytes, h: Header, body: string, extraAD: Bytes): Promise<Bytes> {
  const { key, iv } = await messageKeys(mk);
  try {
    return await aesGcmDecrypt(key, iv, unb64(body), aad(s, h, extraAD));
  } finally {
    wipe(mk, key);
  }
}

export async function ratchetDecrypt(
  state: RatchetState,
  rawHeader: unknown,
  body: string,
  extraAD: Bytes
): Promise<{ state: RatchetState; plaintext: Bytes }> {
  const h = checkHeader(rawHeader);
  const s = clone(state);

  // a delayed message from an earlier point of a chain
  const id = `${h.dh}:${h.n}`;
  const i = s.skipped.findIndex(([k]) => k === id);
  if (i >= 0) {
    const mk = unb64(s.skipped[i][1]);
    s.skipped.splice(i, 1);
    const plaintext = await open(s, mk, h, body, extraAD);
    return { state: s, plaintext };
  }

  if (h.dh !== s.dhr?.x) {
    await skipMessageKeys(s, h.pn);
    await dhRatchet(s, h);
  } else if (h.n < s.nr) {
    // its key was used (or dropped) already: a duplicate or a replay
    throw new Error("Message already received");
  }
  await skipMessageKeys(s, h.n);
  const { ck, mk } = await kdfCK(unb64(s.ckr!));
  s.ckr = b64(ck);
  s.nr += 1;
  const plaintext = await open(s, mk, h, body, extraAD);
  // the other side has our reply chain: no need to keep sending the X3DH header
  s.pending = null;
  return { state: s, plaintext };
}
