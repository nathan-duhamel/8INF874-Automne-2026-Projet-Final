"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { Conversation, TeamChatSummary } from "@/lib/types";
import { api } from "./api";
import { useServerEvent } from "./realtime";
import { useUser } from "./session";

type ConversationsContextValue = {
  conversations: Conversation[] | null;
  /** The team group chat, if the user is on a team. */
  team: TeamChatSummary | null;
  totalUnread: number;
  refresh: () => void;
};

const ConversationsContext = createContext<ConversationsContextValue | null>(null);

/** The inbox: conversation list + unread counts, shared by the sidebar and the tab title. */
export function ConversationsProvider({ children }: { children: ReactNode }) {
  const me = useUser();
  const [conversations, setConversations] = useState<Conversation[] | null>(null);
  const [team, setTeam] = useState<TeamChatSummary | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);

  const load = useCallback(async () => {
    try {
      const res = await api<{ conversations: Conversation[]; team: TeamChatSummary | null }>("/api/chat/conversations");
      setConversations(res.conversations);
      setTeam(res.team);
    } catch {
      // keep showing the last known list; the next event will retry
    }
  }, []);

  // bursts of events (a fast typer, a reconnect) collapse into one request
  const refresh = useCallback(() => {
    clearTimeout(timer.current);
    timer.current = setTimeout(load, 120);
  }, [load]);

  useEffect(() => {
    load();
    return () => clearTimeout(timer.current);
  }, [load]);

  useServerEvent("ready", refresh);
  useServerEvent("message", refresh);
  useServerEvent("team-message", refresh);
  useServerEvent("message-deleted", refresh);
  useServerEvent("team", refresh);
  useServerEvent("read", (e) => {
    if (e.readerId === me.id) refresh();
  });
  useServerEvent("presence", ({ userId, online }) => {
    setConversations((prev) =>
      prev?.map((c) => (c.peer.id === userId ? { ...c, peer: { ...c.peer, online } } : c)) ?? prev
    );
  });

  const value = useMemo(
    () => ({
      conversations,
      team,
      totalUnread: (conversations?.reduce((n, c) => n + c.unread, 0) ?? 0) + (team?.unread ?? 0),
      refresh,
    }),
    [conversations, team, refresh]
  );
  return <ConversationsContext.Provider value={value}>{children}</ConversationsContext.Provider>;
}

export function useConversations() {
  const ctx = useContext(ConversationsContext);
  if (!ctx) throw new Error("useConversations must be used within ConversationsProvider");
  return ctx;
}
