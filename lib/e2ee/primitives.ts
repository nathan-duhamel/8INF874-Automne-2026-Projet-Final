// Standard primitives, all from WebCrypto (browsers and Node share the same API).
// Nothing here is home-made: this file only gives them names and fixed parameters.
//
//   X25519 (RFC 7748)          key agreement: X3DH and the DH ratchet
//   Ed25519 (RFC 8032)         signatures: identity binding, signed prekeys
//   HKDF-SHA-256 (RFC 5869)    key derivation
//   HMAC-SHA-256 (RFC 2104)    symmetric chain ratchet
//   AES-256-GCM (SP 800-38D)   authenticated encryption
//   SHA-256 (FIPS 180-4)       hashes and safety numbers
//
// Keys travel and are stored as JWK (RFC 8037 "OKP" keys).

import { b64url, bytes, type Bytes, unb64url } from "./encoding.ts";

const subtle = () => globalThis.crypto.subtle;

export function randomBytes(n: number): Bytes {
  const out = bytes(n);
  // getRandomValues fills at most 64 KiB per call
  for (let i = 0; i < n; i += 65536) globalThis.crypto.getRandomValues(out.subarray(i, Math.min(n, i + 65536)));
  return out;
}

/** A public OKP key, reduced to exactly the members that define it. */
export type PublicJwk = { kty: "OKP"; crv: "X25519" | "Ed25519"; x: string };
/** A private OKP key (has `d`). */
export type PrivateJwk = PublicJwk & { d: string };
export type KeyPair = { pub: PublicJwk; priv: PrivateJwk };

/** Checks that `jwk` is a well-formed public key on `crv`, and returns a clean copy (no extra members). */
export function publicJwk(jwk: unknown, crv: "X25519" | "Ed25519"): PublicJwk {
  const k = jwk as Partial<PublicJwk> | null;
  if (!k || typeof k !== "object" || k.kty !== "OKP" || k.crv !== crv || typeof k.x !== "string") {
    throw new Error(`Expected an ${crv} public key`);
  }
  if (unb64url(k.x).length !== 32) throw new Error(`Malformed ${crv} public key`);
  return { kty: "OKP", crv, x: k.x };
}

export function privateJwk(jwk: unknown, crv: "X25519" | "Ed25519"): PrivateJwk {
  const k = jwk as Partial<PrivateJwk> | null;
  const pub = publicJwk(k, crv);
  if (typeof k?.d !== "string" || unb64url(k.d).length !== 32) throw new Error(`Malformed ${crv} private key`);
  return { ...pub, d: k.d };
}

/** The 32 raw bytes of a public key (what gets signed, hashed and compared). */
export const rawPublic = (jwk: PublicJwk): Bytes => unb64url(jwk.x);
export const jwkFromRaw = (raw: Uint8Array, crv: "X25519" | "Ed25519"): PublicJwk => publicJwk({ kty: "OKP", crv, x: b64url(raw) }, crv);

async function generate(crv: "X25519" | "Ed25519"): Promise<KeyPair> {
  const usages: KeyUsage[] = crv === "X25519" ? ["deriveBits"] : ["sign", "verify"];
  const pair = (await subtle().generateKey({ name: crv }, true, usages)) as CryptoKeyPair;
  const [pub, priv] = await Promise.all([subtle().exportKey("jwk", pair.publicKey), subtle().exportKey("jwk", pair.privateKey)]);
  return { pub: publicJwk(pub, crv), priv: privateJwk(priv, crv) };
}

export const generateDH = () => generate("X25519");
export const generateSigning = () => generate("Ed25519");

/** X25519(priv, pub). WebCrypto rejects small-order public keys (an all-zero result). */
export async function dh(priv: PrivateJwk, pub: PublicJwk): Promise<Bytes> {
  const [privKey, pubKey] = await Promise.all([
    subtle().importKey("jwk", { ...privateJwk(priv, "X25519"), key_ops: ["deriveBits"] }, { name: "X25519" }, false, ["deriveBits"]),
    subtle().importKey("jwk", publicJwk(pub, "X25519"), { name: "X25519" }, false, []),
  ]);
  return new Uint8Array(await subtle().deriveBits({ name: "X25519", public: pubKey }, privKey, 256)) as Bytes;
}

export async function sign(priv: PrivateJwk, data: Bytes): Promise<Bytes> {
  const key = await subtle().importKey("jwk", { ...privateJwk(priv, "Ed25519"), key_ops: ["sign"] }, { name: "Ed25519" }, false, ["sign"]);
  return new Uint8Array(await subtle().sign({ name: "Ed25519" }, key, data)) as Bytes;
}

export async function verify(pub: PublicJwk, signature: Bytes, data: Bytes): Promise<boolean> {
  if (signature.length !== 64) return false;
  try {
    const key = await subtle().importKey("jwk", publicJwk(pub, "Ed25519"), { name: "Ed25519" }, false, ["verify"]);
    return await subtle().verify({ name: "Ed25519" }, key, signature, data);
  } catch {
    return false;
  }
}

/** HKDF-SHA-256 (RFC 5869): `length` bytes from `ikm`, `salt` and `info`. */
export async function hkdf(ikm: Bytes, salt: Bytes, info: Bytes, length: number): Promise<Bytes> {
  const key = await subtle().importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await subtle().deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, key, length * 8)) as Bytes;
}

export async function hmacSha256(key: Bytes, data: Bytes): Promise<Bytes> {
  const k = await subtle().importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle().sign("HMAC", k, data)) as Bytes;
}

export async function sha256(data: Bytes): Promise<Bytes> {
  return new Uint8Array(await subtle().digest("SHA-256", data)) as Bytes;
}

/** AES-256-GCM with a 128-bit tag (appended to the ciphertext, as WebCrypto does). */
export async function aesGcmEncrypt(key: Bytes | CryptoKey, iv: Bytes, plaintext: Bytes, aad: Bytes): Promise<Bytes> {
  if (iv.length !== 12) throw new Error("AES-GCM needs a 96-bit nonce");
  const k = key instanceof Uint8Array ? await importAesKey(key, ["encrypt"]) : key;
  return new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv, additionalData: aad, tagLength: 128 }, k, plaintext)) as Bytes;
}

/** Throws if the ciphertext, nonce or associated data were tampered with (or the key is wrong). */
export async function aesGcmDecrypt(key: Bytes | CryptoKey, iv: Bytes, ciphertext: Bytes, aad: Bytes): Promise<Bytes> {
  if (iv.length !== 12) throw new Error("AES-GCM needs a 96-bit nonce");
  const k = key instanceof Uint8Array ? await importAesKey(key, ["decrypt"]) : key;
  return new Uint8Array(await subtle().decrypt({ name: "AES-GCM", iv, additionalData: aad, tagLength: 128 }, k, ciphertext)) as Bytes;
}

export function importAesKey(raw: Bytes, usages: KeyUsage[] = ["encrypt", "decrypt"]): Promise<CryptoKey> {
  if (raw.length !== 32) throw new Error("AES-256 needs a 32-byte key");
  return subtle().importKey("raw", raw, { name: "AES-GCM" }, false, usages);
}

/** Whether this runtime has everything the protocol needs (X25519 and Ed25519 are the recent additions). */
export async function cryptoSupported(): Promise<boolean> {
  try {
    if (!globalThis.crypto?.subtle) return false;
    const a = await generateDH();
    const b = await generateDH();
    await dh(a.priv, b.pub);
    const s = await generateSigning();
    const data = randomBytes(8);
    return await verify(s.pub, await sign(s.priv, data), data);
  } catch {
    return false;
  }
}
