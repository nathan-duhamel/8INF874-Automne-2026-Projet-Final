"use client";

import { Fragment, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import Composer from "@/components/chat/Composer";
import EncryptionGate from "@/components/chat/EncryptionGate";
import Lightbox from "@/components/chat/Lightbox";
import MessageContent, { isMediaOnly, messageText } from "@/components/chat/MessageContent";
import { PendingBubble } from "@/components/chat/PendingBubble";
import SecurityPanel from "@/components/chat/SecurityPanel";
import cs from "@/components/chat/chat.module.css";
import Avatar from "@/components/ui/Avatar";
import CopyButton from "@/components/ui/CopyButton";
import Loading from "@/components/ui/Loading";
import ui from "@/components/ui/ui.module.css";
import { api, errorMessage } from "@/lib/client/api";
import { messageState, useE2EE } from "@/lib/client/e2ee/provider";
import { useDeleteMessage } from "@/components/chat/useDeleteMessage";
import { useSecureSend } from "@/lib/client/e2ee/send";
import { clockTime, dateTime, dayLabel, sameDay } from "@/lib/client/format";
import { useServerEvent } from "@/lib/client/realtime";
import { useUser } from "@/lib/client/session";
import type { Attachment } from "@/lib/e2ee/content";
import type { ChatMessage, PublicUser, TeamMessage } from "@/lib/types";
import { useContextMenu } from "@/components/ContextMenu";
import styles from "./ChatView.module.css";
import { useT } from "@/lib/i18n/react";

type Page = { peer: PublicUser; messages: ChatMessage[]; hasMore: boolean; peerLastRead: number };

const TYPING_SEND_EVERY_MS = 2500;
const TYPING_SHOW_FOR_MS = 4000;
/** Consecutive messages from one sender closer than this are grouped together. */
const GROUP_GAP_MS = 5 * 60 * 1000;

/** Merges messages by ID, keeping them sorted - events and fetches can overlap. */
function merge(current: ChatMessage[], incoming: ChatMessage[]): ChatMessage[] {
  if (incoming.length === 0) return current;
  const byId = new Map(current.map((m) => [m.id, m]));
  for (const m of incoming) {
    const old = byId.get(m.id);
    // keep our archived key if a later copy of the message (an event) came without it
    byId.set(m.id, old?.e2ee?.wrappedKey && m.e2ee && !m.e2ee.wrappedKey ? { ...m, e2ee: { ...m.e2ee, wrappedKey: old.e2ee.wrappedKey } } : m);
  }
  return [...byId.values()].sort((a, b) => a.id - b.id);
}

/**
 * One direct conversation, end-to-end encrypted. Messages are stored as ciphertext;
 * each is decrypted on this device (lib/client/e2ee) as it comes into view.
 * Render it with `key={peerId}` so switching conversations starts from a clean state.
 */
export default function ChatView({ peerId, onBack }: { peerId: string; onBack: () => void }) {
  const me = useUser();
  const { menu } = useContextMenu();
  const { engine, status } = useE2EE();
  const t = useT();

  const [peer, setPeer] = useState<PublicUser | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [hasMore, setHasMore] = useState(false);
  const [peerLastRead, setPeerLastRead] = useState(0);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [draft, setDraft] = useState("");
  const [peerTyping, setPeerTyping] = useState(false);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [lightbox, setLightbox] = useState<number | null>(null);
  const [security, setSecurity] = useState(false);

  const rootRef = useRef<HTMLDivElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  const scrollMode = useRef<"bottom" | { prevHeight: number; prevTop: number } | null>("bottom");
  const typingTimer = useRef<ReturnType<typeof setTimeout>>(undefined);
  const lastTypingSent = useRef(0);
  const lastMarkedRead = useRef(0);
  const loaded = peer !== null;

  const target = useMemo(() => ({ kind: "dm" as const, peerId }), [peerId]);
  const onSent = useCallback((m: ChatMessage | TeamMessage) => setMessages((list) => merge(list, [m as ChatMessage])), []);
  const secure = useSecureSend(target, onSent);
  const removal = useDeleteMessage<ChatMessage>(
    "dm",
    (id) => `/api/chat/${encodeURIComponent(peerId)}/messages/${id}`,
    (id, change) => setMessages((list) => list.map((m) => (m.id === id ? change(m) : m)))
  );

  const isNearBottom = () => {
    const el = listRef.current;
    return !el || el.scrollHeight - el.scrollTop - el.clientHeight < 80;
  };

  // ----- loading -----

  const loadLatest = useCallback(async () => {
    try {
      const page = await api<Page>(`/api/chat/${encodeURIComponent(peerId)}/messages`);
      setPeer(page.peer);
      setMessages((m) => merge(m, page.messages));
      setHasMore(page.hasMore);
      setPeerLastRead(page.peerLastRead);
      setLoadError(null);
      scrollMode.current = "bottom";
    } catch (err) {
      setLoadError(errorMessage(err));
    }
  }, [peerId]);

  useEffect(() => {
    loadLatest();
  }, [loadLatest]);

  const loadOlder = async () => {
    const oldest = messages[0]?.id;
    if (!oldest || loadingOlder) return;
    setLoadingOlder(true);
    try {
      const page = await api<Page>(`/api/chat/${encodeURIComponent(peerId)}/messages?before=${oldest}`);
      const el = listRef.current;
      scrollMode.current = el ? { prevHeight: el.scrollHeight, prevTop: el.scrollTop } : null;
      setMessages((m) => merge(m, page.messages));
      setHasMore(page.hasMore);
    } catch (err) {
      setLoadError(errorMessage(err));
    } finally {
      setLoadingOlder(false);
    }
  };

  // After a dropped connection, fetch whatever arrived while we were away.
  useServerEvent("ready", async () => {
    if (!loaded) return loadLatest();
    const newest = messages.at(-1)?.id ?? 0;
    try {
      const page = await api<Page>(`/api/chat/${encodeURIComponent(peerId)}/messages?after=${newest}`);
      if (page.messages.length && isNearBottom()) scrollMode.current = "bottom";
      setMessages((m) => merge(m, page.messages));
      setPeerLastRead((r) => Math.max(r, page.peerLastRead));
      setPeer(page.peer);
    } catch {
      // the next reconnect will try again
    }
  });

  // ----- live events -----

  useServerEvent("message", (msg) => {
    const inThisChat =
      (msg.senderId === peerId && msg.recipientId === me.id) || (msg.senderId === me.id && msg.recipientId === peerId);
    if (!inThisChat) return;
    if (msg.senderId === me.id || isNearBottom()) scrollMode.current = "bottom";
    if (msg.senderId === peerId) setPeerTyping(false);
    const { senderName: _, ...message } = msg;
    setMessages((m) => merge(m, [message]));
  });

  useServerEvent("typing", ({ from }) => {
    if (from !== peerId) return;
    if (isNearBottom()) scrollMode.current = "bottom";
    setPeerTyping(true);
    clearTimeout(typingTimer.current);
    typingTimer.current = setTimeout(() => setPeerTyping(false), TYPING_SHOW_FOR_MS);
  });
  useEffect(() => () => clearTimeout(typingTimer.current), []);

  useServerEvent("read", ({ readerId, peerId: readPeer, lastReadId }) => {
    if (readerId === peerId && readPeer === me.id) setPeerLastRead((r) => Math.max(r, lastReadId));
  });

  useServerEvent("presence", ({ userId, online }) => {
    if (userId === peerId) setPeer((p) => p && { ...p, online });
  });

  // ----- read receipts: mark incoming messages read while this conversation is on screen -----

  useEffect(() => {
    if (!loaded) return;
    const lastIncoming = [...messages].reverse().find((m) => m.senderId === peerId)?.id ?? 0;
    if (lastIncoming <= lastMarkedRead.current) return;
    const mark = () => {
      if (document.visibilityState !== "visible") return;
      lastMarkedRead.current = lastIncoming;
      api(`/api/chat/${encodeURIComponent(peerId)}/read`, { body: { lastId: lastIncoming } }).catch(() => {
        lastMarkedRead.current = 0; // retry next time
      });
    };
    mark();
    document.addEventListener("visibilitychange", mark);
    return () => document.removeEventListener("visibilitychange", mark);
  }, [messages, loaded, peerId]);

  // focus the composer once the conversation is open
  useEffect(() => {
    if (loaded) inputRef.current?.focus({ preventScroll: true });
  }, [loaded, status]);

  // ----- scrolling -----

  useLayoutEffect(() => {
    const el = listRef.current;
    const mode = scrollMode.current;
    if (!el || !mode) return;
    if (mode === "bottom") el.scrollTop = el.scrollHeight;
    else el.scrollTop = mode.prevTop + (el.scrollHeight - mode.prevHeight);
    scrollMode.current = null;
  }, [messages, secure.pending, peerTyping]);

  // ----- sending -----

  const onDraftChange = (value: string) => {
    setDraft(value);
    const now = Date.now();
    if (value.trim() && now - lastTypingSent.current > TYPING_SEND_EVERY_MS) {
      lastTypingSent.current = now;
      api(`/api/chat/${encodeURIComponent(peerId)}/typing`, { body: {} }).catch(() => {});
    }
  };

  // ----- decrypted content -----

  const states = messages.map((m) => messageState(engine, "dm", m));
  const images: Attachment[] = states.flatMap((s) => (s?.status === "ok" ? (s.payload.attachments ?? []).filter((a) => a.kind === "image") : []));
  const openImage = (a: Attachment) => setLightbox(Math.max(0, images.findIndex((x) => x.id === a.id)));

  const contact = engine?.contact(peerId) ?? null;
  const keyState = contact?.changedAt ? "changed" : contact?.verified ? "verified" : "default";
  const blocked =
    contact?.changedAt && contact.wasVerified
      ? t("chat.window.blocked", { name: peer?.username ?? t("chat.window.thisContact") })
      : null;

  // ----- render -----

  if (!loaded) {
    return (
      <div className={ui.empty} style={{ height: "100%" }}>
        {loadError ? (
          <>
            <span className="material-symbols-rounded">error</span>
            <span className="body-md">{loadError}</span>
            <button type="button" className={ui.btn} onClick={loadLatest}>
              {t("chat.window.retry")}
            </button>
          </>
        ) : (
          <Loading fill label={t("chat.window.loading")} />
        )}
      </div>
    );
  }

  const lastMine = [...messages].reverse().find((m) => m.senderId === me.id);
  const seen = lastMine !== undefined && peerLastRead >= lastMine.id;

  return (
    <div className={styles.app} ref={rootRef}>
      <header
        className={styles.header}
        onContextMenu={menu([
          { label: t("chat.window.securityCode"), icon: "encrypted", onSelect: () => setSecurity(true) },
          { label: t("chat.window.copyId"), icon: "content_copy", onSelect: () => navigator.clipboard?.writeText(peer.id) },
          { label: t("chat.window.close"), icon: "close", onSelect: onBack },
        ])}
      >
        <button type="button" className={`${ui.iconBtn} ${styles.back}`} onClick={onBack} aria-label={t("app.back")}>
          <span className="material-symbols-rounded">arrow_back</span>
        </button>
        <Avatar id={peer.id} name={peer.username} online={peer.online} />
        <div className={styles.headerText}>
          <span className="title-md">{peer.username}</span>
          <span className={`body-sm ${peerTyping ? styles.typingLabel : ui.muted}`}>
            {peerTyping ? t("chat.window.typing") : peer.online ? t("chat.window.online") : t("chat.window.offline")}
          </span>
        </div>
        <span className={`${ui.chip} ${ui.mono}`} title={t("chat.window.userId")}>
          {peer.id}
        </span>
        <CopyButton text={peer.id} label={t("chat.window.copyId")} />
        <button
          type="button"
          className={`${ui.iconBtn} ${cs.lockBtn}`}
          data-state={keyState}
          onClick={() => setSecurity(true)}
          aria-label={t("chat.window.lockLabel")}
          title={keyState === "verified" ? t("chat.window.e2eeVerified") : keyState === "changed" ? t("chat.window.codeChanged") : t("chat.window.e2ee")}
        >
          <span className="material-symbols-rounded">{keyState === "verified" ? "verified_user" : keyState === "changed" ? "gpp_maybe" : "lock"}</span>
        </button>
      </header>

      {contact?.changedAt && !contact.wasVerified && (
        <div className={cs.notice}>
          <span className="material-symbols-rounded">gpp_maybe</span>
          <span>{t("chat.window.changedNotice", { name: peer.username })}</span>
          <button type="button" className={`${ui.btn} ${ui.small}`} onClick={() => setSecurity(true)}>
            {t("chat.window.review")}
          </button>
          <button type="button" className={ui.iconBtn} onClick={() => engine?.acknowledgeChange(peerId)} aria-label={t("chat.window.dismiss")}>
            <span className="material-symbols-rounded">close</span>
          </button>
        </div>
      )}

      <EncryptionGate>
        <div className={styles.messages} ref={listRef} role="log" aria-live="polite">
          {hasMore && (
            <button type="button" className={`${ui.btn} ${ui.small} ${styles.older}`} onClick={loadOlder} disabled={loadingOlder}>
              {loadingOlder ? t("chat.window.loadingOlder") : t("chat.window.loadOlder")}
            </button>
          )}
          {messages.length === 0 && secure.pending.length === 0 && (
            <div className={ui.empty}>
              <span className="material-symbols-rounded">waving_hand</span>
              <span className="body-md">{t("chat.window.sayHi", { name: peer.username })}</span>
              <span className="body-sm">{t("chat.window.sayHiHint")}</span>
            </div>
          )}

          {messages.map((m, i) => {
            const prev = messages[i - 1];
            const next = messages[i + 1];
            const mine = m.senderId === me.id;
            const state = states[i];
            const newDay = !prev || !sameDay(prev.createdAt, m.createdAt);
            const startsGroup = newDay || prev.senderId !== m.senderId || m.createdAt - prev.createdAt > GROUP_GAP_MS;
            const endsGroup =
              !next ||
              next.senderId !== m.senderId ||
              next.createdAt - m.createdAt > GROUP_GAP_MS ||
              !sameDay(m.createdAt, next.createdAt);
            const text = messageText(state, m.body);
            return (
              <Fragment key={m.id}>
                {newDay && <div className={`label-sm ${styles.day}`}>{dayLabel(m.createdAt)}</div>}
                <div
                  className={[styles.bubbleRow, mine ? styles.mine : styles.theirs, startsGroup && styles.groupStart]
                    .filter(Boolean)
                    .join(" ")}
                >
                  <div
                    className={`${styles.bubble} ${isMediaOnly(state) ? cs.mediaOnly : ""} selectable`}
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
                            const quote = text.split("\n").map((line) => `> ${line}`).join("\n");
                            setDraft((d) => `${quote}\n${d}`);
                            inputRef.current?.focus();
                          },
                        },
                        mine && !m.deletedAt && { type: "separator" },
                        mine && !m.deletedAt && { label: t("chat.window.deleteForAll"), icon: "delete", danger: true, onSelect: () => removal.ask(m.id) },
                        { type: "separator" },
                        {
                          type: "header",
                          label: m.deletedAt
                            ? t("chat.window.deletedAt", { time: dateTime(m.deletedAt) })
                            : m.e2ee
                              ? t("chat.window.encryptedAt", { time: dateTime(m.createdAt) })
                              : dateTime(m.createdAt),
                        },
                      ];
                    })}
                  >
                    <MessageContent state={state} legacyBody={m.body} onOpenImage={openImage} mine={mine} />
                  </div>
                </div>
                {endsGroup && (
                  <div className={`body-sm ${styles.meta} ${mine ? styles.mine : styles.theirs}`}>
                    {clockTime(m.createdAt)}
                    {m.id === lastMine?.id && seen && t("chat.window.seen")}
                  </div>
                )}
              </Fragment>
            );
          })}

          {secure.pending.map((p) => (
            <div key={p.tempId} className={`${styles.bubbleRow} ${styles.mine} ${styles.groupStart} ${p.stage === "failed" ? "" : styles.pending}`}>
              <div className={styles.bubble}>
                <PendingBubble item={p} onRetry={() => secure.retry(p.tempId)} onDiscard={() => secure.discard(p.tempId)} />
              </div>
            </div>
          ))}

          {peerTyping && (
            <div className={`${styles.bubbleRow} ${styles.theirs} ${styles.groupStart}`}>
              <div className={`${styles.bubble} ${styles.typingBubble}`} aria-label={t("chat.window.isTyping", { name: peer.username })}>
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
          placeholder={t("chat.window.placeholder", { name: peer.username })}
          inputRef={inputRef}
          dropTarget={rootRef}
          blocked={blocked}
        />
      </EncryptionGate>

      {removal.sheet}
      {lightbox !== null && images[lightbox] && <Lightbox images={images} index={lightbox} onIndex={setLightbox} onClose={() => setLightbox(null)} />}
      {security && <SecurityPanel people={[peer]} title={t("chat.window.encryptionWith", { name: peer.username })} onClose={() => setSecurity(false)} />}
    </div>
  );
}
