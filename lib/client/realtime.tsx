"use client";

import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import type { ServerEvents } from "@/lib/types";
import { useSession } from "./session";

type EventName = keyof ServerEvents;
type Listener<E extends EventName> = (data: ServerEvents[E]) => void;

/** Live numbers about this tab's event stream. */
export type RealtimeStats = {
  /** When the current connection came up (null while disconnected). */
  connectedAt: number | null;
  /** Connections opened after the first one. */
  reconnects: number;
  /** Events received since the page loaded. */
  events: number;
  lastEventAt: number | null;
};

type Hub = {
  subscribe<E extends EventName>(event: E, fn: Listener<E>): () => void;
  connected: boolean;
  stats: RealtimeStats;
};

const RealtimeContext = createContext<Hub | null>(null);

// Every event the server can push. Typed as a record so adding an event to
// ServerEvents without listing it here is a compile error.
const EVENT_NAMES: Record<EventName, true> = {
  ready: true,
  message: true,
  typing: true,
  read: true,
  presence: true,
  team: true,
  session: true,
  "team-message": true,
  "team-typing": true,
  "e2ee-devices": true,
  "message-deleted": true,
};
const EVENTS = Object.keys(EVENT_NAMES) as EventName[];

/**
 * Holds the tab's single EventSource and fans events out to subscribers.
 * Every view shares this one connection.
 */
export function RealtimeProvider({ children, paused = false }: { children: ReactNode; paused?: boolean }) {
  const { refresh } = useSession();
  const listeners = useRef(new Map<EventName, Set<(data: unknown) => void>>());
  const [connected, setConnected] = useState(false);
  const stats = useRef<RealtimeStats>({ connectedAt: null, reconnects: 0, events: 0, lastEventAt: null });
  const everConnected = useRef(false);

  useEffect(() => {
    if (paused) {
      stats.current.connectedAt = null;
      setConnected(false);
      return;
    }
    let source: EventSource | null = null;
    let retry: ReturnType<typeof setTimeout> | undefined;
    let stopped = false;

    const open = () => {
      source = new EventSource("/api/events");
      for (const name of EVENTS) {
        source.addEventListener(name, (e) => {
          const data = JSON.parse((e as MessageEvent).data);
          const s = stats.current;
          s.events++;
          s.lastEventAt = Date.now();
          if (name === "ready") {
            if (everConnected.current) s.reconnects++;
            everConnected.current = true;
            s.connectedAt = Date.now();
            setConnected(true);
          }
          listeners.current.get(name)?.forEach((fn) => fn(data));
        });
      }
      source.onerror = () => {
        stats.current.connectedAt = null;
        setConnected(false);
        // The browser retries transient drops by itself. If it gave up (e.g. a
        // 401 because the session expired), check the session and try again.
        if (source?.readyState === EventSource.CLOSED && !stopped) {
          source = null;
          retry = setTimeout(async () => {
            await refresh(); // signs us out if the session is gone, which unmounts this provider
            if (!stopped) open();
          }, 5000);
        }
      };
    };
    open();

    return () => {
      stopped = true;
      clearTimeout(retry);
      source?.close();
    };
  }, [refresh, paused]);

  const hub = useRef<Hub>({
    connected: false,
    stats: stats.current,
    subscribe(event, fn) {
      let set = listeners.current.get(event);
      if (!set) {
        set = new Set();
        listeners.current.set(event, set);
      }
      set.add(fn as (data: unknown) => void);
      return () => set!.delete(fn as (data: unknown) => void);
    },
  });

  return (
    <RealtimeContext.Provider value={{ ...hub.current, connected }}>{children}</RealtimeContext.Provider>
  );
}

/** Calls `handler` for every `event` pushed by the server. The handler can change between renders freely. */
export function useServerEvent<E extends EventName>(event: E, handler: Listener<E>) {
  const ctx = useContext(RealtimeContext);
  if (!ctx) throw new Error("useServerEvent must be used within RealtimeProvider");
  const ref = useRef(handler);
  ref.current = handler;
  const { subscribe } = ctx;
  useEffect(() => subscribe(event, (data) => ref.current(data)), [subscribe, event]);
}

/** The stream's live stats object (mutated in place: read it on a timer, it doesn't trigger renders). */
export function useRealtimeStats(): RealtimeStats | null {
  return useContext(RealtimeContext)?.stats ?? null;
}

export function useRealtimeConnected(): boolean {
  return useContext(RealtimeContext)?.connected ?? false;
}
