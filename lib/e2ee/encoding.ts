// Byte helpers shared by the browser and the server (and the unit tests, under plain Node).

/** A Uint8Array backed by a real ArrayBuffer: what WebCrypto accepts as a BufferSource. */
export type Bytes = Uint8Array<ArrayBuffer>;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

export const utf8 = (s: string): Bytes => encoder.encode(s) as Bytes;
export const fromUtf8 = (b: Uint8Array): string => decoder.decode(b);

export function bytes(n: number): Bytes {
  return new Uint8Array(n);
}

export function copy(b: Uint8Array): Bytes {
  const out = bytes(b.length);
  out.set(b);
  return out;
}

export function concat(...parts: Uint8Array[]): Bytes {
  const out = bytes(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) {
    out.set(p, i);
    i += p.length;
  }
  return out;
}

/** Big-endian unsigned 32-bit integer. */
export function u32(n: number): Bytes {
  const out = bytes(4);
  new DataView(out.buffer).setUint32(0, n >>> 0);
  return out;
}

/**
 * Length-prefixed concatenation: every part is preceded by its length, so two
 * different lists of parts can never encode to the same bytes (unlike a plain
 * concat, where ["ab", "c"] and ["a", "bc"] collide). Used for all associated data.
 */
export function encodeParts(...parts: (Uint8Array | string)[]): Bytes {
  return concat(...parts.flatMap((p) => {
    const b = typeof p === "string" ? utf8(p) : p;
    return [u32(b.length), b];
  }));
}

export function b64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}

export function unb64(s: string): Bytes {
  if (typeof s !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw new Error("Invalid base64");
  const bin = atob(s);
  const out = bytes(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export const b64url = (b: Uint8Array) => b64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

export function unb64url(s: string): Bytes {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("Invalid base64url");
  const std = s.replace(/-/g, "+").replace(/_/g, "/");
  return unb64(std + "=".repeat((4 - (std.length % 4)) % 4));
}

/** Compares two byte strings in time that depends only on their length. */
export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** Best-effort wipe of secret bytes once they're no longer needed. */
export function wipe(...arrays: (Uint8Array | null | undefined)[]) {
  for (const a of arrays) a?.fill(0);
}

/** Validates a base64 string that must decode to exactly `len` bytes (or at most `max`). */
export function isB64(s: unknown, opts: { len?: number; max?: number } = {}): s is string {
  if (typeof s !== "string") return false;
  try {
    const n = unb64(s).length;
    if (opts.len !== undefined && n !== opts.len) return false;
    if (opts.max !== undefined && n > opts.max) return false;
    return true;
  } catch {
    return false;
  }
}
