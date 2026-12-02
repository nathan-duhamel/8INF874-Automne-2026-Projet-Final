// The account's master key, wrapped under the password (Argon2id, RFC 9106).
//
// The master key is random; the password only protects it. Changing the password
// re-wraps the same master key, so history stays readable. The server stores the
// wrapped key, but the password-derived key never leaves the browser (it is a
// different derivation, with its own salt, from the server's scrypt hash).

import { argon2id } from "hash-wasm";
import { b64, type Bytes, encodeParts, isB64, unb64 } from "./encoding.ts";
import { aesGcmDecrypt, aesGcmEncrypt, randomBytes } from "./primitives.ts";
import { PROTOCOL } from "./x3dh.ts";

/** OWASP's first recommended Argon2id setting: 64 MiB, 3 passes, 1 lane (well under a second in a browser). */
export const ARGON2_DEFAULTS = { m: 65536, t: 3, p: 1 };

export type KeyBackup = {
  v: 1;
  kdf: { alg: "argon2id"; m: number; t: number; p: number; salt: string };
  iv: string;
  ct: string;
};

async function passwordKey(password: string, kdf: KeyBackup["kdf"]): Promise<Bytes> {
  const out = await argon2id({
    password: password.normalize("NFKC"),
    salt: unb64(kdf.salt),
    memorySize: kdf.m,
    iterations: kdf.t,
    parallelism: kdf.p,
    hashLength: 32,
    outputType: "binary",
  });
  return new Uint8Array(out) as Bytes;
}

const aad = (userId: string) => encodeParts(PROTOCOL, "master-key", userId);

export async function wrapMasterKey(master: Bytes, password: string, userId: string, params = ARGON2_DEFAULTS): Promise<KeyBackup> {
  const kdf = { alg: "argon2id" as const, ...params, salt: b64(randomBytes(16)) };
  const key = await passwordKey(password, kdf);
  const iv = randomBytes(12);
  const ct = await aesGcmEncrypt(key, iv, master, aad(userId));
  key.fill(0);
  return { v: 1, kdf, iv: b64(iv), ct: b64(ct) };
}

export class WrongPasswordError extends Error {
  constructor() {
    super("That password doesn't unlock these keys");
  }
}

export async function unwrapMasterKey(backup: KeyBackup, password: string, userId: string): Promise<Bytes> {
  const key = await passwordKey(password, checkKeyBackup(backup).kdf);
  try {
    return await aesGcmDecrypt(key, unb64(backup.iv), unb64(backup.ct), aad(userId));
  } catch {
    throw new WrongPasswordError();
  } finally {
    key.fill(0);
  }
}

/** Shape check (the server runs it too). Bounds the cost a stored backup can make a browser pay. */
export function checkKeyBackup(raw: unknown): KeyBackup {
  const b = raw as Partial<KeyBackup> | null;
  const k = b?.kdf;
  const int = (v: unknown, min: number, max: number) => Number.isSafeInteger(v) && (v as number) >= min && (v as number) <= max;
  if (
    !b ||
    b.v !== 1 ||
    !k ||
    k.alg !== "argon2id" ||
    !int(k.m, 19456, 262144) ||
    !int(k.t, 1, 10) ||
    !int(k.p, 1, 4) ||
    !isB64(k.salt, { len: 16 }) ||
    !isB64(b.iv, { len: 12 }) ||
    !isB64(b.ct, { len: 48 })
  ) {
    throw new Error("Malformed key backup");
  }
  return { v: 1, kdf: { alg: "argon2id", m: k.m!, t: k.t!, p: k.p!, salt: k.salt! }, iv: b.iv!, ct: b.ct! };
}
