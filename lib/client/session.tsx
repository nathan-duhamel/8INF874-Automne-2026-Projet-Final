"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import type { SessionUser } from "@/lib/types";
import { api, SESSION_CHECK_EVENT } from "./api";
import { forgetDeviceUnlock } from "./e2ee/handoff";

type SessionContextValue = {
  user: SessionUser | null;
  setUser: (user: SessionUser | null) => void;
  /** Re-reads the session from the server (team changes, forced password change...). */
  refresh: () => Promise<void>;
  logout: (opts?: { everywhere?: boolean }) => Promise<void>;
};

const SessionContext = createContext<SessionContextValue | null>(null);

export function SessionProvider({
  initialUser,
  children,
}: {
  initialUser: SessionUser | null;
  children: ReactNode;
}) {
  const [user, setUser] = useState(initialUser);

  const refresh = useCallback(async () => {
    try {
      const res = await api<{ user: SessionUser }>("/api/auth/me");
      setUser(res.user);
    } catch (err) {
      if ((err as { status?: number }).status === 401) setUser(null);
    }
  }, []);

  // any API call refused because the session must change its password (reset from the
  // CLI): re-read the session so the right screen shows
  useEffect(() => {
    const onCheck = () => void refresh();
    window.addEventListener(SESSION_CHECK_EVENT, onCheck);
    return () => window.removeEventListener(SESSION_CHECK_EVENT, onCheck);
  }, [refresh]);

  const logout = useCallback(
    async (opts: { everywhere?: boolean } = {}) => {
      // this device forgets the key that opens its encryption state: the password is needed again
      if (user) await forgetDeviceUnlock(user.id);
      try {
        await api("/api/auth/logout", { body: { all: !!opts.everywhere } });
      } finally {
        setUser(null);
      }
    },
    [user]
  );

  const value = useMemo(() => ({ user, setUser, refresh, logout }), [user, refresh, logout]);
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession() {
  const ctx = useContext(SessionContext);
  if (!ctx) throw new Error("useSession must be used within SessionProvider");
  return ctx;
}

/** For components that only render once signed in. */
export function useUser(): SessionUser {
  const { user } = useSession();
  if (!user) throw new Error("useUser called while signed out");
  return user;
}
