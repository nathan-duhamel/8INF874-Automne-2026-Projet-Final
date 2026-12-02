import "server-only";
import type { ServerEvents } from "@/lib/types";

type EventName = keyof ServerEvents;
/** `session` is the hashed session token the connection belongs to (so one session can be closed on its own). */
type Client = { send: (event: EventName, data: unknown) => void; close: () => void; session: string };

/** More than this many live connections for one user and the oldest is closed (tabs left open, or abuse). */
const MAX_CONNECTIONS_PER_USER = 8;

// One user can have several connections (several tabs, or a phone and a laptop),
// so each user maps to a set. Lives on globalThis so every route bundle shares it.
const g = globalThis as unknown as { __messengerBus?: Map<string, Set<Client>> };
const clients = (g.__messengerBus ??= new Map<string, Set<Client>>());

export function publish<E extends EventName>(userId: string, event: E, data: ServerEvents[E]) {
  clients.get(userId)?.forEach((c) => c.send(event, data));
}

export function broadcast<E extends EventName>(event: E, data: ServerEvents[E]) {
  clients.forEach((set) => set.forEach((c) => c.send(event, data)));
}

export function isOnline(userId: string): boolean {
  return (clients.get(userId)?.size ?? 0) > 0;
}

export function onlineUserIds(): string[] {
  return [...clients.keys()];
}

export function connectionCount(): number {
  let n = 0;
  clients.forEach((set) => (n += set.size));
  return n;
}

/** Closes the live connections of one session (it was locked or signed out). */
export function closeSession(session: string) {
  clients.forEach((set) => set.forEach((c) => c.session === session && c.close()));
}

/** Closes every live connection a user has (after their account was disabled or deleted). */
export function disconnectUser(userId: string) {
  clients.get(userId)?.forEach((c) => c.close());
}

/** Registers a live connection; returns the function that unregisters it. */
export function connect(userId: string, client: Client): () => void {
  let set = clients.get(userId);
  if (!set) {
    set = new Set();
    clients.set(userId, set);
  }
  const cameOnline = set.size === 0;
  if (set.size >= MAX_CONNECTIONS_PER_USER) set.values().next().value?.close();
  set.add(client);
  if (cameOnline) broadcast("presence", { userId, online: true });

  return () => {
    const current = clients.get(userId);
    if (!current?.delete(client)) return;
    if (current.size === 0) {
      clients.delete(userId);
      broadcast("presence", { userId, online: false });
    }
  };
}
