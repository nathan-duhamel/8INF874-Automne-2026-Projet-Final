import { idbDelete } from "./idb";

// The password is what unlocks the encryption keys, and the browser only sees it
// at a few moments: signing in, creating the account, unlocking the lock screen
// and changing it. Those screens hand it over here; the encryption provider takes
// it (once) as soon as it mounts. It's never stored, only kept in memory until taken.

let pending: { userId: string | null; password: string; at: number } | null = null;

/** `userId` may be unknown yet (sign-in screen); the provider checks it when it's known. */
export function handOverPassword(password: string, userId: string | null = null) {
  pending = { userId, password, at: Date.now() };
  // never let it linger in memory if nobody takes it
  setTimeout(() => {
    if (pending && Date.now() - pending.at >= 60_000) pending = null;
  }, 60_000);
}

export function takePassword(userId: string): string | null {
  const p = pending;
  pending = null;
  if (!p || (p.userId && p.userId !== userId) || Date.now() - p.at > 60_000) return null;
  return p.password;
}

/** Listeners for a password handed over while the provider is already running (lock screen, password change). */
const listeners = new Set<() => void>();
export function onPasswordHandedOver(fn: () => void) {
  listeners.add(fn);
  return () => void listeners.delete(fn);
}
export function notifyPasswordHandedOver() {
  listeners.forEach((fn) => fn());
}

/**
 * Signing out: this device forgets the key that unlocks its encryption state.
 * What stays in IndexedDB (sessions, prekeys) is sealed, and needs the password again.
 */
export async function forgetDeviceUnlock(userId: string) {
  await Promise.all([idbDelete(`${userId}/dk`), idbDelete(`${userId}/mk`)]).catch(() => {});
}
