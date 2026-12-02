"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { Team } from "@/lib/types";
import { api } from "./api";
import { useServerEvent } from "./realtime";

type TeamContextValue = {
  /** undefined while loading, null when not on a team. */
  team: Team | null | undefined;
  /** Adopt a team returned by an action (create, join, kick...) without refetching. */
  setTeam: (team: Team | null) => void;
  refresh: () => void;
};

const TeamContext = createContext<TeamContextValue | null>(null);

/** The user's team (their group chat) - members and presence - shared by every view. */
export function TeamProvider({ children }: { children: ReactNode }) {
  const [team, setTeam] = useState<Team | null | undefined>(undefined);
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);

  const load = useCallback(async () => {
    try {
      setTeam((await api<{ team: Team | null }>("/api/team")).team);
    } catch {
      // keep the last known team; the next event retries
    }
  }, []);

  const refresh = useCallback(() => {
    clearTimeout(timer.current);
    timer.current = setTimeout(load, 100);
  }, [load]);

  useEffect(() => {
    load();
    return () => clearTimeout(timer.current);
  }, [load]);

  useServerEvent("team", refresh);
  useServerEvent("session", refresh);
  useServerEvent("ready", refresh);
  useServerEvent("presence", ({ userId, online }) =>
    setTeam(
      (t) =>
        t && {
          ...t,
          members: t.members.map((m) =>
            m.id === userId ? { ...m, online, lastSeenAt: online ? m.lastSeenAt : Date.now() } : m
          ),
        }
    )
  );

  const value = useMemo(() => ({ team, setTeam, refresh }), [team, refresh]);
  return <TeamContext.Provider value={value}>{children}</TeamContext.Provider>;
}

export function useTeam() {
  const ctx = useContext(TeamContext);
  if (!ctx) throw new Error("useTeam must be used within TeamProvider");
  return ctx;
}
