// Safety numbers: a short, comparable form of two people's identity keys.
// Comparing them out of band (reading them out, or scanning the QR code) detects
// a key directory that handed out someone else's keys.
//
// Like Signal's: each person's half is 30 digits from 5200 iterations of SHA-256
// over their identity keys and user ID; the two halves are ordered by user ID, so
// both people see the same 60 digits.

import { b64, concat, type Bytes, encodeParts } from "./encoding.ts";
import { rawPublic, sha256 } from "./primitives.ts";
import type { IdentityPublic } from "./x3dh.ts";

const ITERATIONS = 5200;
const VERSION = Uint8Array.of(0, 1) as Bytes;

const identityBytes = (ik: IdentityPublic) => concat(rawPublic(ik.sig), rawPublic(ik.dh));

/** A stable ID for an identity: base64 SHA-256 of both public keys. Used to pin and compare. */
export async function identityFingerprint(ik: IdentityPublic): Promise<string> {
  return b64(await sha256(encodeParts("CtrlEsc-identity", identityBytes(ik))));
}

/** One person's 30 digits. */
export async function fingerprintDigits(userId: string, ik: IdentityPublic): Promise<string> {
  const key = identityBytes(ik);
  let h = await sha256(concat(VERSION, key, new TextEncoder().encode(userId)));
  for (let i = 1; i < ITERATIONS; i++) h = await sha256(concat(h, key));
  let out = "";
  for (let i = 0; i < 6; i++) {
    let n = 0;
    for (let j = 0; j < 5; j++) n = n * 256 + h[i * 5 + j];
    out += String(n % 100000).padStart(5, "0");
  }
  return out;
}

/** The 60-digit safety number for a pair of people, in 12 groups of 5. */
export async function safetyNumber(a: { userId: string; identity: IdentityPublic }, b: { userId: string; identity: IdentityPublic }) {
  const [first, second] = [a, b].sort((x, y) => (x.userId < y.userId ? -1 : x.userId > y.userId ? 1 : 0));
  const digits = (await fingerprintDigits(first.userId, first.identity)) + (await fingerprintDigits(second.userId, second.identity));
  return { digits, groups: digits.match(/.{5}/g)! };
}
