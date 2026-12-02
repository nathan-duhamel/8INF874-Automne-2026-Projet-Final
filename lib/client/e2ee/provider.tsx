"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { WrongPasswordError } from "@/lib/e2ee/backup";
import { cryptoSupported } from "@/lib/e2ee/primitives";
import type { ChatMessage, TeamMessage } from "@/lib/types";
import { errorMessage } from "../api";
import { useServerEvent } from "../realtime";
import { useUser } from "../session";
import { E2EEEngine, type MessageState } from "./engine";
import { onPasswordHandedOver, takePassword } from "./handoff";

/**
 * - starting: opening this device's keys
 * - locked: this device needs the password once (e.g. it was already signed in before encryption existed)
 * - recover: the password doesn't unwrap the keys (an administrator reset it): the old one does
 * - ready / unsupported (browser lacks X25519/Ed25519) / error
 */
export type E2EEStatus = "starting" | "locked" | "recover" | "ready" | "unsupported" | "error";

type E2EEContextValue = {
  status: E2EEStatus;
  engine: E2EEEngine | null;
  error: string | null;
  /** Bumps whenever decrypted content or contacts' keys change, so consumers re-render. */
  version: number;
  unlock: (password: string) => Promise<void>;
  recover: (oldPassword: string, currentPassword: string) => Promise<void>;
  reset: (password: string) => Promise<void>;
  retry: () => void;
};

const E2EEContext = createContext<E2EEContextValue | null>(null);

const channelName = (userId: string) => `messenger-e2ee:${userId}`;

type Opened = { engine: E2EEEngine; withPassword: boolean } | { status: "locked" | "recover" | "unsupported" };

/**
 * Opening the keys, shared by every mount of the provider for the same account. The
 * sign-in screen hands the password over once; if the provider remounts while the
 * keys are being opened (React does that in development, for one), the new mount
 * waits for the same attempt instead of finding no password and asking for it again.
 */
const openings = new Map<string, Promise<Opened>>();

function openKeys(userId: string): Promise<Opened> {
  const running = openings.get(userId);
  if (running) return running;
  const p = (async (): Promise<Opened> => {
    if (!(await cryptoSupported())) return { status: "unsupported" };
    const password = takePassword(userId);
    if (password) {
      try {
        return { engine: await E2EEEngine.unlock(userId, password), withPassword: true };
      } catch (err) {
        if (err instanceof WrongPasswordError) return { status: "recover" };
        throw err;
      }
    }
    const engine = await E2EEEngine.resume(userId);
    return engine ? { engine, withPassword: false } : { status: "locked" };
  })();
  openings.set(userId, p);
  const done = () => {
    if (openings.get(userId) === p) openings.delete(userId);
  };
  p.then(done, done);
  return p;
}

export function E2EEProvider({ children }: { children: ReactNode }) {
  const me = useUser();
  const [status, setStatus] = useState<E2EEStatus>("starting");
  const [engine, setEngine] = useState<E2EEEngine | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [version, setVersion] = useState(0);
  const [attempt, setAttempt] = useState(0);
  const statusRef = useRef(status);
  statusRef.current = status;
  const channel = useRef<BroadcastChannel | null>(null);

  const ready = useCallback(
    async (e: E2EEEngine, announce: boolean) => {
      await e.ensureDevice();
      setEngine(e);
      setStatus("ready");
      setError(null);
      e.scheduleInbox();
      if (announce) channel.current?.postMessage("unlocked");
    },
    []
  );

  /** Opens with a password: first-time setup, or unwrapping the keys. */
  const unlock = useCallback(
    async (password: string) => {
      try {
        await ready(await E2EEEngine.unlock(me.id, password), true);
      } catch (err) {
        if (err instanceof WrongPasswordError) {
          setStatus("recover");
          throw err;
        }
        throw err;
      }
    },
    [me.id, ready]
  );

  const recover = useCallback(
    async (oldPassword: string, currentPassword: string) => ready(await E2EEEngine.recover(me.id, oldPassword, currentPassword), true),
    [me.id, ready]
  );

  const reset = useCallback(async (password: string) => ready(await E2EEEngine.reset(me.id, password), true), [me.id, ready]);

  // start: a password handed over by the sign-in screen, or keys this device kept
  useEffect(() => {
    let cancelled = false;
    (async () => {
      setStatus("starting");
      try {
        const opened = await openKeys(me.id);
        if (cancelled) return;
        if ("engine" in opened) await ready(opened.engine, opened.withPassword);
        else setStatus(opened.status);
      } catch (err) {
        if (!cancelled) {
          setError(errorMessage(err));
          setStatus("error");
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [me.id, ready, attempt]);

  // the lock screen (or a password change) handed over the password while we were waiting for it
  useEffect(
    () =>
      onPasswordHandedOver(() => {
        const password = takePassword(me.id);
        if (password && (statusRef.current === "locked" || statusRef.current === "error")) unlock(password).catch(() => {});
      }),
    [me.id, unlock]
  );

  // another tab of this browser unlocked: the keys are in IndexedDB now
  useEffect(() => {
    if (typeof BroadcastChannel === "undefined") return;
    const ch = new BroadcastChannel(channelName(me.id));
    channel.current = ch;
    ch.onmessage = async (e) => {
      if (e.data === "unlocked" && statusRef.current !== "ready") {
        const engine = await E2EEEngine.resume(me.id).catch(() => null);
        if (engine) await ready(engine, false).catch(() => {});
      }
    };
    return () => {
      ch.close();
      channel.current = null;
    };
  }, [me.id, ready]);

  useEffect(() => engine?.onChange(() => setVersion((v) => v + 1)), [engine]);

  // new envelopes for this device: open them
  useServerEvent("message", (m) => {
    if (m.e2ee && m.senderId !== me.id) engine?.scheduleInbox();
  });
  useServerEvent("team-message", (m) => {
    if (m.e2ee && m.senderId !== me.id) engine?.scheduleInbox();
  });
  useServerEvent("ready", () => engine?.scheduleInbox());
  useServerEvent("e2ee-devices", ({ userId }) => {
    // one of our own devices was added or removed (maybe this one)
    if (userId === me.id) engine?.ensureDevice().catch(() => {});
  });

  const retry = useCallback(() => setAttempt((n) => n + 1), []);

  const value = useMemo(
    () => ({ status, engine, error, version, unlock, recover, reset, retry }),
    [status, engine, error, version, unlock, recover, reset, retry]
  );
  return <E2EEContext.Provider value={value}>{children}</E2EEContext.Provider>;
}

export function useE2EE() {
  const ctx = useContext(E2EEContext);
  if (!ctx) throw new Error("useE2EE must be used within E2EEProvider");
  return ctx;
}

const PENDING: MessageState = { status: "pending" };
const DELETED: MessageState = { status: "deleted" };

/**
 * Where a stored message stands: deleted, decrypted (or decrypting), or null for
 * a plain-text message from before encryption.
 */
export function messageState(engine: E2EEEngine | null, kind: "dm" | "team", m: ChatMessage | TeamMessage): MessageState | null {
  if (m.deletedAt) return DELETED;
  if (!m.e2ee) return null;
  return engine ? engine.state(kind, m) : PENDING;
}

/** The decrypted content of a stored message (re-renders when it becomes available). */
export function useMessageState(kind: "dm" | "team", m: ChatMessage | TeamMessage | null | undefined): MessageState | null {
  const { engine } = useE2EE();
  return m ? messageState(engine, kind, m) : null;
}
