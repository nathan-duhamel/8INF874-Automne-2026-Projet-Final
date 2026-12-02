import "server-only";
import { HttpError } from "./http";

// In-memory sliding window. Good enough for a single Node process; swap for
// Redis or similar if this ever runs on more than one instance.
const g = globalThis as unknown as { __messengerRate?: Map<string, number[]> };
const hits = (g.__messengerRate ??= new Map<string, number[]>());

export function rateLimit(key: string, max: number, windowMs: number) {
  const now = Date.now();
  const recent = (hits.get(key) ?? []).filter((t) => now - t < windowMs);
  if (recent.length >= max) {
    hits.set(key, recent);
    const retry = Math.ceil((windowMs - (now - recent[0])) / 1000);
    throw new HttpError(429, `Too many attempts. Try again in ${retry}s`);
  }
  recent.push(now);
  hits.set(key, recent);

  // keep the map from growing forever
  if (hits.size > 10_000) {
    for (const [k, times] of hits) {
      if (times.every((t) => now - t >= windowMs)) hits.delete(k);
    }
  }
}
