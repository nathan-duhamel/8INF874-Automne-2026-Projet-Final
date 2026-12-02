// The RSA scheme: hybrid encryption with RSA-OAEP + AES-GCM, authenticated with RSA-PSS.
//
// This is the "core" scheme of the course project, kept next to the X3DH / Double
// Ratchet one the messenger uses (see README.md for the comparison). It only uses
// WebCrypto, so it runs the same in the browser and in Node.
//
//   RSA-OAEP-3072 / SHA-256    protects the AES session key (key transport)
//   RSA-PSS-3072  / SHA-256    signs every packet (sender authentication)
//   AES-256-GCM                encrypts the content, header as associated data
//
// A packet:
//
//   h    header: v, from, to, sid (session ID), seq (counter), ts (ms)    in clear, authenticated
//   ek   RSA-OAEP(K, label = from|to|sid)  only in the first packet of a session
//   ct   AES-GCM(K, nonce = 0^32 | seq (64 bits), plaintext, AAD = header)
//   sig  RSA-PSS(from's signing key, header | ek | ct)
//
// Design choices (details and justification in README.md):
// - Each identity has two RSA key pairs, one to decrypt (OAEP) and one to sign (PSS):
//   never the same key for two algorithms.
// - Private keys are non-extractable CryptoKeys: they can be used, never read out.
// - Encrypt-then-sign, and the signature covers the whole packet. The receiver checks
//   the signature *before* any RSA decryption, so unauthenticated input never reaches
//   OAEP (no padding oracle to probe).
// - Sender and recipient are bound three times: in the signed bytes, in the AES-GCM
//   associated data and in the OAEP label. Stripping Alice's signature and re-signing
//   as Mallory (or redirecting to Carol) therefore fails to decrypt.
// - Nonces are never random under a long-lived key: K is fresh per session and the
//   nonce is the message counter, so (K, nonce) can't repeat. The receiver recomputes
//   the nonce from `seq` instead of trusting one from the wire.
// - Replay: `seq` must strictly increase within a session, and `ts` must be within
//   MAX_SKEW_MS of the receiver's clock (so a whole old session can't be replayed
//   after the receiver forgot it).
// - Session keys rotate after `maxMessages` messages or `maxAgeMs`, whichever first.

import { b64, b64url, concat, type Bytes, encodeParts, fromUtf8, u32, unb64, unb64url, utf8 } from "./encoding.ts";
import { aesGcmDecrypt, aesGcmEncrypt, randomBytes, sha256 } from "./primitives.ts";

export const RSA_PROTOCOL = "CtrlEsc-RSA-v1";
export const DEFAULT_MODULUS_BITS = 3072;
/** Public keys below this are refused (NIST SP 800-131A: 2048 bits minimum). */
export const MIN_MODULUS_BITS = 2048;
const HASH = "SHA-256";
/** PSS salt = hash length (RFC 8017 recommendation). */
const PSS_SALT_LENGTH = 32;
/** How far a packet's timestamp may be from the receiver's clock. */
export const MAX_SKEW_MS = 5 * 60_000;

const subtle = () => globalThis.crypto.subtle;
const OAEP = { name: "RSA-OAEP", hash: HASH } as const;
const PSS = { name: "RSA-PSS", hash: HASH } as const;

// ---------- keys ----------

export type RsaPublicJwk = { kty: "RSA"; alg: "RSA-OAEP-256" | "PS256"; n: string; e: string };
/** What the key directory publishes for a user. */
export type RsaPublicIdentity = { userId: string; enc: RsaPublicJwk; sig: RsaPublicJwk };
/** A user's own identity: the public part plus non-extractable private keys. */
export type RsaIdentity = { pub: RsaPublicIdentity; priv: { enc: CryptoKey; sig: CryptoKey } };

async function generatePair(algorithm: "RSA-OAEP" | "RSA-PSS", bits: number, extractable: boolean) {
  const usages: KeyUsage[] = algorithm === "RSA-OAEP" ? ["encrypt", "decrypt"] : ["sign", "verify"];
  const pair = (await subtle().generateKey(
    { name: algorithm, modulusLength: bits, publicExponent: new Uint8Array([1, 0, 1]), hash: HASH },
    extractable,
    usages
  )) as CryptoKeyPair;
  // the public key is always exportable, whatever `extractable` says
  const jwk = await subtle().exportKey("jwk", pair.publicKey);
  return { pub: rsaPublicJwk(jwk, algorithm === "RSA-OAEP" ? "RSA-OAEP-256" : "PS256"), priv: pair.privateKey };
}

/**
 * A new identity: an RSA-OAEP pair (to receive session keys) and an RSA-PSS pair (to sign).
 * `extractable` only exists so a test can show that the default really is non-extractable.
 */
export async function generateRsaIdentity(userId: string, bits = DEFAULT_MODULUS_BITS, extractable = false): Promise<RsaIdentity> {
  if (bits < MIN_MODULUS_BITS) throw new Error(`RSA keys must be at least ${MIN_MODULUS_BITS} bits`);
  const [enc, sig] = await Promise.all([generatePair("RSA-OAEP", bits, extractable), generatePair("RSA-PSS", bits, extractable)]);
  return { pub: { userId, enc: enc.pub, sig: sig.pub }, priv: { enc: enc.priv, sig: sig.priv } };
}

/** Modulus size in bits (leading zero bits of the big-endian encoding don't count). */
function modulusBits(n: Bytes): number {
  let i = 0;
  while (i < n.length && n[i] === 0) i++;
  if (i === n.length) return 0;
  return (n.length - i) * 8 - Math.clz32(n[i]) + 24;
}

/** Checks a public RSA key from someone else and returns a clean copy: right algorithm, e = 65537, ≥ 2048 bits. */
export function rsaPublicJwk(jwk: unknown, alg: RsaPublicJwk["alg"]): RsaPublicJwk {
  const k = jwk as Partial<RsaPublicJwk> | null;
  if (!k || typeof k !== "object" || k.kty !== "RSA" || typeof k.n !== "string" || typeof k.e !== "string") {
    throw new Error("Expected an RSA public key");
  }
  if (k.alg !== undefined && k.alg !== alg) throw new Error(`Expected an ${alg} key, got ${k.alg}`);
  if (k.e !== "AQAB") throw new Error("Only the public exponent 65537 is accepted");
  if (modulusBits(unb64url(k.n)) < MIN_MODULUS_BITS) throw new Error(`RSA key too short (< ${MIN_MODULUS_BITS} bits)`);
  return { kty: "RSA", alg, n: k.n, e: k.e };
}

export function rsaPublicIdentity(x: unknown): RsaPublicIdentity {
  const p = x as Partial<RsaPublicIdentity> | null;
  if (!p || typeof p.userId !== "string") throw new Error("Malformed RSA identity");
  return { userId: p.userId, enc: rsaPublicJwk(p.enc, "RSA-OAEP-256"), sig: rsaPublicJwk(p.sig, "PS256") };
}

const importEnc = (k: RsaPublicJwk) => subtle().importKey("jwk", rsaPublicJwk(k, "RSA-OAEP-256"), OAEP, false, ["encrypt"]);
const importSig = (k: RsaPublicJwk) => subtle().importKey("jwk", rsaPublicJwk(k, "PS256"), PSS, false, ["verify"]);

/**
 * Fingerprint of an identity, to compare out of band (in person, by phone): 64 hex digits
 * in groups of 4. If the key directory swaps a key, the fingerprint changes.
 */
export async function rsaFingerprint(id: RsaPublicIdentity): Promise<string> {
  const p = rsaPublicIdentity(id);
  const h = await sha256(encodeParts(RSA_PROTOCOL, "fingerprint", p.userId, unb64url(p.enc.n), unb64url(p.sig.n)));
  return [...h].map((b) => b.toString(16).padStart(2, "0")).join("").match(/.{4}/g)!.join(" ");
}

// ---------- the low-level operations ----------

/** RSA-OAEP-SHA-256 encryption of a short secret (the AES key), bound to `label`. */
export async function oaepWrap(recipient: RsaPublicJwk, secret: Bytes, label: Bytes): Promise<Bytes> {
  return new Uint8Array(await subtle().encrypt({ ...OAEP, label }, await importEnc(recipient), secret)) as Bytes;
}

export async function oaepUnwrap(priv: CryptoKey, wrapped: Bytes, label: Bytes): Promise<Bytes> {
  return new Uint8Array(await subtle().decrypt({ ...OAEP, label }, priv, wrapped)) as Bytes;
}

export async function pssSign(priv: CryptoKey, data: Bytes): Promise<Bytes> {
  return new Uint8Array(await subtle().sign({ ...PSS, saltLength: PSS_SALT_LENGTH }, priv, data)) as Bytes;
}

export async function pssVerify(pub: RsaPublicJwk, signature: Bytes, data: Bytes): Promise<boolean> {
  try {
    return await subtle().verify({ ...PSS, saltLength: PSS_SALT_LENGTH }, await importSig(pub), signature, data);
  } catch {
    return false;
  }
}

// ---------- packets ----------

export type RsaHeader = { v: 1; from: string; to: string; sid: string; seq: number; ts: number };
export type RsaPacket = { h: RsaHeader; ek?: string; ct: string; sig: string };

function u64(n: number): Bytes {
  if (!Number.isSafeInteger(n) || n < 0) throw new Error("Expected a non-negative integer");
  const out = new Uint8Array(8) as Bytes;
  new DataView(out.buffer).setBigUint64(0, BigInt(n));
  return out;
}

/** The 96-bit GCM nonce of message `seq`: 32 zero bits then the 64-bit counter. Unique per key by construction. */
export const nonceFor = (seq: number): Bytes => concat(u32(0), u64(seq));

/** Unambiguous encoding of the header: AES-GCM associated data, and part of what's signed. */
export const headerBytes = (h: RsaHeader): Bytes =>
  encodeParts(RSA_PROTOCOL, "header", String(h.v), h.from, h.to, h.sid, u64(h.seq), u64(h.ts));

/** OAEP label: the wrapped key only opens for this sender, this recipient and this session. */
export const keyLabel = (h: Pick<RsaHeader, "from" | "to" | "sid">): Bytes => encodeParts(RSA_PROTOCOL, "session-key", h.from, h.to, h.sid);

/** What RSA-PSS signs: the whole packet. */
export const signedBytes = (h: RsaHeader, ek: Bytes | null, ct: Bytes): Bytes =>
  encodeParts(RSA_PROTOCOL, "packet", headerBytes(h), ek ?? new Uint8Array(0), ct);

function checkPacket(x: unknown): RsaPacket {
  const p = x as Partial<RsaPacket> | null;
  const h = p?.h as Partial<RsaHeader> | undefined;
  if (
    !p || !h || h.v !== 1 ||
    typeof h.from !== "string" || typeof h.to !== "string" || typeof h.sid !== "string" ||
    !Number.isSafeInteger(h.seq) || h.seq! < 0 || !Number.isSafeInteger(h.ts) || h.ts! < 0 ||
    typeof p.ct !== "string" || typeof p.sig !== "string" || (p.ek !== undefined && typeof p.ek !== "string")
  ) {
    throw new RsaPacketError("malformed", "Malformed packet");
  }
  return { h: { v: 1, from: h.from, to: h.to, sid: h.sid, seq: h.seq!, ts: h.ts! }, ek: p.ek, ct: p.ct, sig: p.sig };
}

/** Why a packet was refused, so tests (and a UI) can tell the attacks apart. */
export type RsaRejection = "malformed" | "not-for-me" | "unknown-sender" | "stale" | "bad-signature" | "unknown-session" | "replay" | "decrypt-failed";

export class RsaPacketError extends Error {
  readonly reason: RsaRejection;
  constructor(reason: RsaRejection, message: string) {
    super(message);
    this.reason = reason;
    this.name = "RsaPacketError";
  }
}

// ---------- sending ----------

/**
 * Runs async operations one at a time, in call order. Both sides need it: a check
 * ("is this seq new?", "is there a session?") and the state update that follows are
 * separated by awaits, so two concurrent calls could otherwise both pass the check.
 */
class Serial {
  private tail: Promise<unknown> = Promise.resolve();
  run<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.tail.then(fn, fn);
    this.tail = next.catch(() => {});
    return next;
  }
}

export type RotationPolicy = { maxMessages: number; maxAgeMs: number };
export const DEFAULT_ROTATION: RotationPolicy = { maxMessages: 100, maxAgeMs: 60 * 60_000 };

/** `n` is the recipient's OAEP modulus: if their key changes, the session is renewed. */
type OutSession = { sid: string; n: string; key: CryptoKey; ek: Bytes; next: number; created: number };

/** The sending side of one identity: one session (one AES key) per recipient, rotated per the policy. */
export class RsaSender {
  private sessions = new Map<string, OutSession>();
  private serial = new Serial();
  /** How many session keys were created so far (for tests and measurements). */
  rotations = 0;

  private readonly me: RsaIdentity;
  private readonly policy: RotationPolicy;
  private readonly now: () => number;

  constructor(me: RsaIdentity, policy: RotationPolicy = DEFAULT_ROTATION, now: () => number = Date.now) {
    this.me = me;
    this.policy = policy;
    this.now = now;
  }

  /** Forgets the current session key with `userId`: the next message starts a new one. */
  rotate(userId: string) {
    this.sessions.delete(userId);
  }

  private async session(to: RsaPublicIdentity): Promise<OutSession> {
    const cur = this.sessions.get(to.userId);
    const t = this.now();
    if (cur && cur.n === to.enc.n && cur.next < this.policy.maxMessages && t - cur.created < this.policy.maxAgeMs) return cur;
    // a fresh 256-bit AES key, generated non-extractable except for the one OAEP wrap
    const raw = randomBytes(32);
    const sid = b64url(randomBytes(16));
    const ek = await oaepWrap(to.enc, raw, keyLabel({ from: this.me.pub.userId, to: to.userId, sid }));
    const key = await subtle().importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt"]);
    raw.fill(0);
    const s: OutSession = { sid, n: to.enc.n, key, ek, next: 0, created: t };
    this.sessions.set(to.userId, s);
    this.rotations++;
    return s;
  }

  async send(to: RsaPublicIdentity, text: string): Promise<RsaPacket> {
    return this.sendBytes(to, utf8(text));
  }

  /** Packets come out in call order, so a caller sending them as they resolve keeps seq order. */
  sendBytes(to: RsaPublicIdentity, plaintext: Bytes): Promise<RsaPacket> {
    return this.serial.run(() => this.sendNow(to, plaintext));
  }

  private async sendNow(to: RsaPublicIdentity, plaintext: Bytes): Promise<RsaPacket> {
    const s = await this.session(to);
    const seq = s.next++;
    const h: RsaHeader = { v: 1, from: this.me.pub.userId, to: to.userId, sid: s.sid, seq, ts: this.now() };
    const ct = await aesGcmEncrypt(s.key, nonceFor(seq), plaintext, headerBytes(h));
    const ek = seq === 0 ? s.ek : null;
    const sig = await pssSign(this.me.priv.sig, signedBytes(h, ek, ct));
    return { h, ...(ek ? { ek: b64(ek) } : {}), ct: b64(ct), sig: b64(sig) };
  }
}

// ---------- receiving ----------

type InSession = { from: string; key: CryptoKey; lastSeq: number };

/** Returns the sender's identity *as pinned by the receiver* (trust on first use, or checked fingerprint). */
export type RsaDirectory = (userId: string) => RsaPublicIdentity | undefined | Promise<RsaPublicIdentity | undefined>;

export type RsaReceived = { from: string; text: string; sid: string; seq: number; ts: number };

/** The receiving side of one identity. */
export class RsaReceiver {
  private sessions = new Map<string, InSession>();
  private serial = new Serial();

  private readonly me: RsaIdentity;
  private readonly directory: RsaDirectory;
  private readonly now: () => number;
  private readonly maxSkewMs: number;

  constructor(me: RsaIdentity, directory: RsaDirectory, now: () => number = Date.now, maxSkewMs = MAX_SKEW_MS) {
    this.me = me;
    this.directory = directory;
    this.now = now;
    this.maxSkewMs = maxSkewMs;
  }

  async receive(input: unknown): Promise<RsaReceived> {
    const { from, plaintext, sid, seq, ts } = await this.receiveBytes(input);
    return { from, text: fromUtf8(plaintext), sid, seq, ts };
  }

  /** Packets are processed one at a time: the replay check and the counter update can't interleave. */
  receiveBytes(input: unknown): Promise<{ from: string; plaintext: Bytes; sid: string; seq: number; ts: number }> {
    return this.serial.run(() => this.receiveNow(input));
  }

  private async receiveNow(input: unknown) {
    const p = checkPacket(input);
    const { h } = p;
    if (h.to !== this.me.pub.userId) throw new RsaPacketError("not-for-me", "This packet is addressed to someone else");
    const sender = await this.directory(h.from);
    if (!sender) throw new RsaPacketError("unknown-sender", `No pinned key for ${h.from}`);
    if (Math.abs(this.now() - h.ts) > this.maxSkewMs) throw new RsaPacketError("stale", "Timestamp outside the accepted window");

    let ek: Bytes | null, ct: Bytes, sig: Bytes;
    try {
      ek = p.ek === undefined ? null : unb64(p.ek);
      ct = unb64(p.ct);
      sig = unb64(p.sig);
    } catch {
      throw new RsaPacketError("malformed", "Malformed packet");
    }

    // 1. authenticity first: nothing unauthenticated reaches RSA decryption
    if (!(await pssVerify(sender.sig, sig, signedBytes(h, ek, ct)))) {
      throw new RsaPacketError("bad-signature", `Not signed by ${h.from}`);
    }

    // 2. the session key
    let s = this.sessions.get(h.sid);
    if (s && s.from !== h.from) throw new RsaPacketError("unknown-session", "Session belongs to another sender");
    if (!s) {
      if (!ek) throw new RsaPacketError("unknown-session", "Unknown session and no key in the packet");
      let raw: Bytes;
      try {
        raw = await oaepUnwrap(this.me.priv.enc, ek, keyLabel(h));
      } catch {
        throw new RsaPacketError("decrypt-failed", "The session key doesn't open");
      }
      if (raw.length !== 32) throw new RsaPacketError("decrypt-failed", "Bad session key length");
      const key = await subtle().importKey("raw", raw, { name: "AES-GCM" }, false, ["decrypt"]);
      raw.fill(0);
      s = { from: h.from, key, lastSeq: -1 };
    }

    // 3. anti-replay: strictly increasing counter within the session
    if (h.seq <= s.lastSeq) throw new RsaPacketError("replay", `Message ${h.seq} already seen (last ${s.lastSeq})`);

    // 4. content: nonce recomputed from seq, header as associated data
    let plaintext: Bytes;
    try {
      plaintext = await aesGcmDecrypt(s.key, nonceFor(h.seq), ct, headerBytes(h));
    } catch {
      throw new RsaPacketError("decrypt-failed", "AES-GCM authentication failed");
    }
    // state only changes once everything checked out
    s.lastSeq = h.seq;
    this.sessions.set(h.sid, s);
    return { from: h.from, plaintext, sid: h.sid, seq: h.seq, ts: h.ts };
  }
}

/** Size of a packet as it would travel (compact JSON), in bytes. */
export const packetSize = (p: RsaPacket) => utf8(JSON.stringify(p)).length;
