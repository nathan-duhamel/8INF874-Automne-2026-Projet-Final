"use client";

import { Fragment, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import Composer from "@/components/chat/Composer";
import EncryptionGate from "@/components/chat/EncryptionGate";
import Lightbox from "@/components/chat/Lightbox";
import MessageContent, { isMediaOnly, messageText } from "@/components/chat/MessageContent";
import { PendingBubble } from "@/components/chat/PendingBubble";
import SecurityPanel from "@/components/chat/SecurityPanel";
import cs from "@/components/chat/chat.module.css";
import { useContextMenu } from "@/components/ContextMenu";
import Avatar from "@/components/ui/Avatar";
import Loading from "@/components/ui/Loading";
import ui from "@/components/ui/ui.module.css";
import { api, errorMessage } from "@/lib/client/api";
import { useConversations } from "@/lib/client/conversations";
import { messageState, useE2EE } from "@/lib/client/e2ee/provider";
import { useDeleteMessage } from "@/components/chat/useDeleteMessage";
import { useSecureSend } from "@/lib/client/e2ee/send";
import { clockTime, dateTime, dayLabel, sameDay, listOf } from "@/lib/client/format";
import { useServerEvent } from "@/lib/client/realtime";
import { useUser } from "@/lib/client/session";
import { useTeam } from "@/lib/client/team";
import type { Attachment } from "@/lib/e2ee/content";
import type { ChatMessage, TeamMessage } from "@/lib/types";
import chat from "./ChatView.module.css";
import styles from "./TeamChatView.module.css";
import { useT } from "@/lib/i18n/react";

type Page = { team: { id: string; name: string }; messages: TeamMessage[]; hasMore: boolean };

const TYPING_SEND_EVERY_MS = 2500;
const TYPING_SHOW_FOR_MS = 4000;
const GROUP_GAP_MS = 5 * 60 * 1000;

function merge(current: TeamMessage[], incoming: TeamMessage[]): TeamMessage[] {
  if (!incoming.length) return current;
  const byId = new Map(current.map((m) => [m.id, m]));
  for (const m of incoming) {
    const old = byId.get(m.id);
    // keep our archived key if a later copy of the message (an event) came without it
    byId.set(m.id, old?.e2ee?.wrappedKey && m.e2ee && !m.e2ee.wrappedKey ? { ...m, e2ee: { ...m.e2ee, wrappedKey: old.e2ee.wrappedKey } } : m);
  }
  return [...byId.values()].sort((a, b) => a.id - b.id);
}

/** An icon for an automatic team-chat line, from its wording. */
function systemIcon(body: string): string {
  if (/ joined the team| created the team/.test(body)) return "person_add";
  if (/ left the team| was removed/.test(body)) return "person_remove";
  if (/team owner/.test(body)) return "shield_person";
  return "info";
}

/**
 * The team's group chat. A message is encrypted once; its key goes to every device of
 * every other member over pairwise Double Ratchet sessions (see lib/client/e2ee/engine.ts).
 */
export default function TeamChatView({ onBack, onOpenTeam }: { onBack: () => void; onOpenTeam: () => void }) {
  const me = useUser();
  const { menu } = useContextMenu();
  const { team } = useTeam();
  const { refresh: refreshInbox } = useConversations();
  const { engine, status } = useE2EE();
  const t = useT();

  const [teamInfo, setTeamInfo] = useState<Page["team"] | null>(null);
  const [messages, setMessages] = useState<TeamMessage[]>([]);
  const [hasMore, setHasMore] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [draft, setDraft] = useState("");
  const [typing, setTyping] = useState<Map<string, string>>(new Map());
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [lightbox, setLightbox] = useState<number | null>(null);
  const [security, setSecurity] = useState(false);
  /** Teammates without encryption keys yet: they can't read new messages until they sign in again. */
  const [noKeys, setNoKeys] = useState<string[]>([]);

  const rootRef = useRef<HTMLDivElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const scrollMode = useRef<"bottom" | { prevHeight: number; prevTop: number } | null>("bottom");
  const typingTimers = useRef(new Map<string, ReturnType<typeof setTimeout>>());
  const lastTypingSent = useRef(0);
  const lastMarked = useRef(0);

  const target = useMemo(() => (teamInfo ? { kind: "team" as const, teamId: teamInfo.id } : null), [teamInfo]);
  const onSent = useCallback((m: ChatMessage | TeamMessage) => setMessages((list) => merge(list, [m as TeamMessage])), []);
  const secure = useSecureSend(target, onSent);
  const removal = useDeleteMessage<TeamMessage>(
    "team",
    (id) => `/api/team/chat/${id}`,
    (id, change) => setMessages((list) => list.map((m) => (m.id === id ? change(m) : m)))
  );

  const checkKeys = useCallback(() => {
    api<{ missing: string[] }>("/api/e2ee/recipients?team=1").then((r) => setNoKeys(r.missing), () => {});
  }, []);
  useEffect(() => {
    if (teamInfo) checkKeys();
  }, [teamInfo, team?.members.length, checkKeys]);
  useServerEvent("e2ee-devices", ({ userId }) => {
    if (team?.members.some((m) => m.id === userId)) checkKeys();
  });

  const isNearBottom = () => {
    const el = listRef.current;
    return !el || el.scrollHeight - el.scrollTop - el.clientHeight < 80;
  };

  const load = useCallback(async () => {
    try {
      const page = await api<Page>("/api/team/chat");
      setTeamInfo(page.team);
      setMessages(page.messages);
      setHasMore(page.hasMore);
      setLoadError(null);
      scrollMode.current = "bottom";
    } catch (err) {
      setTeamInfo(null);
      setLoadError(errorMessage(err));
    }
  }, []);

  // (re)load on open and whenever the team itself changes (joined, left, switched)
  useEffect(() => {
    lastMarked.current = 0;
    load();
  }, [load, team?.id]);

  useServerEvent("ready", async () => {
    const newest = messages.at(-1)?.id;
    if (!teamInfo || newest === undefined) return load();
    try {
      const page = await api<Page>(`/api/team/chat?after=${newest}`);
      if (page.messages.length && isNearBottom()) scrollMode.current = "bottom";
      setMessages((m) => merge(m, page.messages));
    } catch {}
  });

  useServerEvent("team-message", (msg) => {
    if (msg.teamId !== teamInfo?.id) return;
    if (msg.senderId === me.id || isNearBottom()) scrollMode.current = "bottom";
    if (msg.senderId) clearTyping(msg.senderId);
    setMessages((m) => merge(m, [msg]));
  });

  const clearTyping = (id: string) => {
    clearTimeout(typingTimers.current.get(id));
    setTyping((t) => {
      if (!t.has(id)) return t;
      const n = new Map(t);
      n.delete(id);
      return n;
    });
  };

  useServerEvent("team-typing", ({ teamId, from, name }) => {
    if (teamId !== teamInfo?.id) return;
    if (isNearBottom()) scrollMode.current = "bottom";
    setTyping((t) => new Map(t).set(from, name));
    clearTimeout(typingTimers.current.get(from));
    typingTimers.current.set(from, setTimeout(() => clearTyping(from), TYPING_SHOW_FOR_MS));
  });
  useEffect(() => {
    const timers = typingTimers.current;
    return () => timers.forEach((t) => clearTimeout(t));
  }, []);

  // mark read while the chat is on screen and the tab is visible
  useEffect(() => {
    if (!teamInfo) return;
    const newest = messages.at(-1)?.id ?? 0;
    if (newest <= lastMarked.current) return;
    const mark = () => {
      if (document.visibilityState !== "visible") return;
      lastMarked.current = newest;
      api("/api/team/chat/read", { body: { lastId: newest } }).then(refreshInbox, () => {
        lastMarked.current = 0;
      });
    };
    mark();
    document.addEventListener("visibilitychange", mark);
    return () => document.removeEventListener("visibilitychange", mark);
  }, [messages, teamInfo, refreshInbox]);

  useEffect(() => {
    if (teamInfo) inputRef.current?.focus({ preventScroll: true });
  }, [teamInfo, status]);

  useLayoutEffect(() => {
    const el = listRef.current;
    const mode = scrollMode.current;
    if (!el || !mode) return;
    if (mode === "bottom") el.scrollTop = el.scrollHeight;
    else el.scrollTop = mode.prevTop + (el.scrollHeight - mode.prevHeight);
    scrollMode.current = null;
  }, [messages, typing, secure.pending]);

  const loadOlder = async () => {
    const oldest = messages[0]?.id;
    if (!oldest || loadingOlder) return;
    setLoadingOlder(true);
    try {
      const page = await api<Page>(`/api/team/chat?before=${oldest}`);
      const el = listRef.current;
      scrollMode.current = el ? { prevHeight: el.scrollHeight, prevTop: el.scrollTop } : null;
      setMessages((m) => merge(m, page.messages));
      setHasMore(page.hasMore);
    } finally {
      setLoadingOlder(false);
    }
  };

  const onDraftChange = (value: string) => {
    setDraft(value);
    const now = Date.now();
    if (value.trim() && now - lastTypingSent.current > TYPING_SEND_EVERY_MS) {
      lastTypingSent.current = now;
      api("/api/team/chat/typing", { body: {} }).catch(() => {});
    }
  };

  // ----- decrypted content -----

  const states = messages.map((m) => messageState(engine, "team", m));
  const images: Attachment[] = states.flatMap((st) => (st?.status === "ok" ? (st.payload.attachments ?? []).filter((a) => a.kind === "image") : []));
  const openImage = (a: Attachment) => setLightbox(Math.max(0, images.findIndex((x) => x.id === a.id)));

  if (!teamInfo && !loadError) return <Loading fill label={t("chat.team.loading")} />;
  if (!teamInfo) {
    return (
      <div className={ui.empty} style={{ height: "100%" }}>
        <span className="material-symbols-rounded">groups</span>
        <span className="body-md">{loadError ?? t("common.loading")}</span>
        {loadError && (
          <button type="button" className={ui.btn} onClick={onOpenTeam}>
            {t("app.sections.team")}
          </button>
        )}
      </div>
    );
  }

  const members = team?.members ?? [];
  const online = members.filter((m) => m.online).length;
  const typingNames = [...typing.values()];
  const others = members.filter((m) => m.id !== me.id);
  const changed = others.filter((m) => engine?.contact(m.id)?.changedAt);
  const blockedBy = changed.find((m) => engine?.contact(m.id)?.wasVerified);
  const noKeyNames = others.filter((m) => noKeys.includes(m.id)).map((m) => m.username);

  return (
    <div className={chat.app} ref={rootRef}>
      <header className={chat.header}>
        <button type="button" className={`${ui.iconBtn} ${chat.back}`} onClick={onBack} aria-label={t("app.back")}>
          <span className="material-symbols-rounded">arrow_back</span>
        </button>
        <span className={styles.teamBadge}>{teamInfo.name.slice(0, 1).toUpperCase()}</span>
        <div className={chat.headerText}>
          <span className="title-md">{teamInfo.name}</span>
          <span className={`body-sm ${typingNames.length ? chat.typingLabel : ui.muted}`}>
            {typingNames.length
              ? t("chat.team.typing", { count: typingNames.length, names: listOf(typingNames) })
              : t("chat.team.members", { count: members.length, online })}
          </span>
        </div>
        <div className={styles.roster}>
          {members.map((m) => (
            <span key={m.id} title={m.username}>
              <Avatar id={m.id} name={m.username} online={m.online} small />
            </span>
          ))}
        </div>
        <button
          type="button"
          className={`${ui.iconBtn} ${cs.lockBtn}`}
          data-state={changed.length ? "changed" : "default"}
          onClick={() => setSecurity(true)}
          aria-label={t("chat.team.lockLabel")}
          title={t("chat.window.e2ee")}
        >
          <span className="material-symbols-rounded">{changed.length ? "gpp_maybe" : "lock"}</span>
        </button>
      </header>

      {changed.length > 0 && !blockedBy && (
        <div className={cs.notice}>
          <span className="material-symbols-rounded">gpp_maybe</span>
          <span>
            {t("chat.team.changedNotice", { count: changed.length, names: listOf(changed.map((m) => m.username)) })}
          </span>
          <button type="button" className={`${ui.btn} ${ui.small}`} onClick={() => setSecurity(true)}>
            {t("chat.window.review")}
          </button>
          <button type="button" className={ui.iconBtn} onClick={() => changed.forEach((m) => engine?.acknowledgeChange(m.id))} aria-label={t("chat.window.dismiss")}>
            <span className="material-symbols-rounded">close</span>
          </button>
        </div>
      )}
      {noKeyNames.length > 0 && (
        <div className={cs.notice}>
          <span className="material-symbols-rounded">key_off</span>
          <span>
            {t("chat.team.noKeys", { count: noKeyNames.length, names: listOf(noKeyNames) })}
          </span>
        </div>
      )}

      <EncryptionGate>
      <div className={chat.messages} ref={listRef} role="log" aria-live="polite">
        {hasMore && (
          <button type="button" className={`${ui.btn} ${ui.small} ${chat.older}`} onClick={loadOlder} disabled={loadingOlder}>
            {loadingOlder ? t("chat.window.loadingOlder") : t("chat.window.loadOlder")}
          </button>
        )}
        {messages.map((m, i) => {
          const prev = messages[i - 1];
          const newDay = !prev || !sameDay(prev.createdAt, m.createdAt);
          const day = newDay && <div className={`label-sm ${chat.day}`}>{dayLabel(m.createdAt)}</div>;
          if (m.kind === "system") {
            return (
              <Fragment key={m.id}>
                {day}
                <div className={styles.system} title={dateTime(m.createdAt)}>
                  <span className="material-symbols-rounded">{systemIcon(m.body)}</span>
                  <span className="selectable">{m.body}</span>
                  <span className={styles.systemTime}>{clockTime(m.createdAt)}</span>
                </div>
              </Fragment>
            );
          }
          const mine = m.senderId === me.id;
          const state = states[i];
          const text = messageText(state, m.body);
          const startsGroup =
            newDay || !prev || prev.kind === "system" || prev.senderId !== m.senderId || m.createdAt - prev.createdAt > GROUP_GAP_MS;
          return (
            <Fragment key={m.id}>
              {day}
              <div className={`${styles.row} ${mine ? styles.mineRow : ""} ${startsGroup ? styles.groupStart : ""}`}>
                {!mine && (
                  <span className={styles.avatarSlot}>
                    {startsGroup && m.senderId && <Avatar id={m.senderId} name={m.senderName ?? "?"} small />}
                  </span>
                )}
                <div className={styles.stack}>
                  {startsGroup && (
                    <span className={styles.sender}>
                      {mine ? t("chat.team.you") : (m.senderName ?? t("chat.team.former"))} · {clockTime(m.createdAt)}
                    </span>
                  )}
                  <div
                    className={`${chat.bubble} ${styles.bubble} ${mine ? styles.mineBubble : ""} ${isMediaOnly(state) ? cs.mediaOnly : ""} selectable`}
                    title={dateTime(m.createdAt)}
                    onContextMenu={menu(() => {
                      const selection = window.getSelection()?.toString() ?? "";
                      return [
                        !!selection && { label: t("chat.window.copySelection"), icon: "content_copy", onSelect: () => navigator.clipboard?.writeText(selection) },
                        !!text && { label: t("chat.window.copyMessage"), icon: "content_copy", onSelect: () => navigator.clipboard?.writeText(text) },
                        !!text && {
                          label: t("chat.window.quote"),
                          icon: "format_quote",
                          onSelect: () => {
                            setDraft((d) => `> ${m.senderName ?? ""}: ${text.split("\n")[0]}\n${d}`);
                            inputRef.current?.focus();
                          },
                        },
                        mine && !m.deletedAt && { type: "separator" },
                        mine && !m.deletedAt && { label: t("chat.window.deleteForAll"), icon: "delete", danger: true, onSelect: () => removal.ask(m.id) },
                      ];
                    })}
                  >
                    <MessageContent state={state} legacyBody={m.body} onOpenImage={openImage} mine={mine} />
                  </div>
                </div>
              </div>
            </Fragment>
          );
        })}
        {secure.pending.map((p) => (
          <div key={p.tempId} className={`${styles.row} ${styles.mineRow} ${styles.groupStart}`} style={p.stage === "failed" ? undefined : { opacity: 0.6 }}>
            <div className={styles.stack}>
              <div className={`${chat.bubble} ${styles.bubble} ${styles.mineBubble}`}>
                <PendingBubble item={p} onRetry={() => secure.retry(p.tempId)} onDiscard={() => secure.discard(p.tempId)} />
              </div>
            </div>
          </div>
        ))}
        {typingNames.length > 0 && (
          <div className={`${styles.row} ${styles.groupStart}`}>
            <span className={styles.avatarSlot} />
            <div className={`${chat.bubble} ${chat.typingBubble} ${styles.bubble}`} aria-label={t("chat.team.typingLabel", { names: listOf(typingNames) })}>
              <span />
              <span />
              <span />
            </div>
          </div>
        )}
      </div>

      <Composer
        value={draft}
        onChange={onDraftChange}
        onSend={(text, drafts) => {
          setDraft("");
          lastTypingSent.current = 0;
          scrollMode.current = "bottom";
          secure.send(text, drafts);
        }}
        placeholder={t("chat.window.placeholder", { name: teamInfo.name })}
        inputRef={inputRef}
        dropTarget={rootRef}
        blocked={
          blockedBy
            ? t("chat.window.blocked", { name: blockedBy.username })
            : null
        }
      />
      </EncryptionGate>

      {removal.sheet}
      {lightbox !== null && images[lightbox] && <Lightbox images={images} index={lightbox} onIndex={setLightbox} onClose={() => setLightbox(null)} />}
      {security && <SecurityPanel people={others} title={t("chat.team.encryption", { name: teamInfo.name })} onClose={() => setSecurity(false)} />}
    </div>
  );
}
