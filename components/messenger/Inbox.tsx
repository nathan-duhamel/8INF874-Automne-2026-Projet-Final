"use client";

import { useState, type FormEvent } from "react";
import { useContextMenu } from "@/components/ContextMenu";
import Avatar from "@/components/ui/Avatar";
import CopyButton from "@/components/ui/CopyButton";
import Loading from "@/components/ui/Loading";
import ui from "@/components/ui/ui.module.css";
import { api, errorMessage } from "@/lib/client/api";
import { useConversations } from "@/lib/client/conversations";
import { useMessageState } from "@/lib/client/e2ee/provider";
import { payloadIcon, statePreview } from "@/lib/client/e2ee/preview";
import { shortTime } from "@/lib/client/format";
import { useUser } from "@/lib/client/session";
import { useTeam } from "@/lib/client/team";
import type { ChatMessage, PublicUser, TeamMember, TeamMessage } from "@/lib/types";
import styles from "./Inbox.module.css";
import { useT } from "@/lib/i18n/react";

/** What the conversation pane shows: a direct chat or the team chat. */
export type Selection = { kind: "dm"; peer: { id: string; username: string } } | { kind: "team" };

/** The conversation list: your ID, a "start a chat" box, the team chat and every direct conversation. */
export default function Inbox({
  selected,
  openChat,
  openTeamChat,
}: {
  selected: Selection | null;
  openChat: (peer: { id: string; username: string }) => void;
  openTeamChat: () => void;
}) {
  const me = useUser();
  const { conversations, team: teamChat, refresh } = useConversations();
  const { menu } = useContextMenu();
  const teammates = useTeammates(me.id);
  const t = useT();

  const [query, setQuery] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const startChat = async (e: FormEvent) => {
    e.preventDefault();
    if (!query.trim() || busy) return;
    setBusy(true);
    setError(null);
    try {
      const { user } = await api<{ user: PublicUser }>(`/api/users/lookup?q=${encodeURIComponent(query.trim())}`);
      if (user.id === me.id) throw new Error(t("messages.ownId"));
      openChat(user);
      setQuery("");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className={styles.app}>
      <section className={styles.top}>
        <div className={styles.myId}>
          <div>
            <div className={`label-sm ${ui.muted}`}>{t("messages.yourId")}</div>
            <div className={`mono-body selectable ${styles.idValue}`}>{me.id}</div>
          </div>
          <CopyButton text={me.id} label={t("messages.copyId")} />
        </div>

        <form className={styles.newChat} onSubmit={startChat}>
          <input
            className={ui.input}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setError(null);
            }}
            placeholder={t("messages.placeholder")}
            aria-label={t("messages.placeholderLabel")}
            spellCheck={false}
          />
          <button type="submit" className={`${ui.btn} ${ui.primary}`} disabled={!query.trim() || busy}>
            <span className="material-symbols-rounded">edit_square</span>
            {t("messages.chat")}
          </button>
        </form>
        {error && (
          <div className={ui.error} role="alert">
            <span className="material-symbols-rounded">error</span>
            {error}
          </div>
        )}

        {teammates.length > 0 && (
          <div className={styles.teammates}>
            <span className={`label-sm ${ui.muted}`}>{t("team.members")}</span>
            <div className={styles.teammateRow}>
              {teammates.map((m) => (
                <button
                  key={m.id}
                  type="button"
                  className={styles.teammate}
                  onClick={() => openChat(m)}
                  title={t("messages.messageName", { name: m.username })}
                  onContextMenu={menu([
                    { label: t("messages.messageName", { name: m.username }), icon: "chat", onSelect: () => openChat(m) },
                    { label: t("messages.copyUserId"), icon: "content_copy", onSelect: () => navigator.clipboard?.writeText(m.id) },
                  ])}
                >
                  <Avatar id={m.id} name={m.username} online={m.online} />
                  <span className="body-sm">{m.username}</span>
                </button>
              ))}
            </div>
          </div>
        )}
      </section>

      <section className={styles.list} aria-label={t("messages.conversations")}>
        {teamChat && (
          <button
            type="button"
            className={`${styles.row} ${styles.teamRow}`}
            data-selected={selected?.kind === "team" || undefined}
            aria-current={selected?.kind === "team" || undefined}
            onClick={openTeamChat}
          >
            <span className={styles.teamBadge}>{teamChat.teamName.slice(0, 1).toUpperCase()}</span>
            <span className={styles.rowText}>
              <span className={styles.rowTop}>
                <span className={`title-sm ${styles.name}`}>
                  {teamChat.teamName} <span className={styles.teamTag}>{t("messages.team")}</span>
                </span>
                {teamChat.lastMessage && (
                  <span className={`body-sm ${ui.faint}`}>{shortTime(teamChat.lastMessage.createdAt)}</span>
                )}
              </span>
              <span className={styles.rowBottom}>
                <span className={`body-sm ${styles.preview} ${teamChat.unread ? styles.unreadText : ""}`}>
                  {teamChat.lastMessage ? (
                    teamChat.lastMessage.kind === "system" ? (
                      teamChat.lastMessage.body
                    ) : (
                      <>
                        {teamChat.lastMessage.senderId === me.id ? t("messages.you") : teamChat.lastMessage.senderName}: <Preview kind="team" message={teamChat.lastMessage} />
                      </>
                    )
                  ) : (
                    t("messages.teamChat")
                  )}
                </span>
                {teamChat.unread > 0 && <span className={ui.badge}>{teamChat.unread}</span>}
              </span>
            </span>
          </button>
        )}
        {conversations === null ? (
          <Loading label={t("messages.loading")} />
        ) : conversations.length === 0 ? (
          <div className={ui.empty}>
            <span className="material-symbols-rounded">forum</span>
            <span className="body-md">{t("messages.none")}</span>
            <span className="body-sm">{t("messages.noneHint")}</span>
          </div>
        ) : (
          conversations.map((c) => {
            const mine = c.lastMessage.senderId === me.id;
            const isOpen = selected?.kind === "dm" && selected.peer.id === c.peer.id;
            return (
              <button
                key={c.peer.id}
                type="button"
                className={styles.row}
                data-selected={isOpen || undefined}
                aria-current={isOpen || undefined}
                onClick={() => openChat(c.peer)}
                onContextMenu={menu([
                  { label: t("messages.openChat"), icon: "open_in_new", onSelect: () => openChat(c.peer) },
                  c.unread > 0 && {
                    label: t("messages.markRead"),
                    icon: "mark_chat_read",
                    onSelect: () =>
                      api(`/api/chat/${c.peer.id}/read`, { body: { lastId: c.lastMessage.id } }).then(refresh, () => {}),
                  },
                  { type: "separator" },
                  { label: t("messages.copyUserId"), icon: "content_copy", onSelect: () => navigator.clipboard?.writeText(c.peer.id) },
                ])}
              >
                <Avatar id={c.peer.id} name={c.peer.username} online={c.peer.online} />
                <span className={styles.rowText}>
                  <span className={styles.rowTop}>
                    <span className={`title-sm ${styles.name}`}>{c.peer.username}</span>
                    <span className={`body-sm ${ui.faint}`}>{shortTime(c.lastMessage.createdAt)}</span>
                  </span>
                  <span className={styles.rowBottom}>
                    <span className={`body-sm ${styles.preview} ${c.unread ? styles.unreadText : ""}`}>
                      {mine && t("messages.youPrefix")}
                      <Preview kind="dm" message={c.lastMessage} />
                    </span>
                    {c.unread > 0 && <span className={ui.badge}>{c.unread}</span>}
                  </span>
                </span>
              </button>
            );
          })
        )}
      </section>
    </div>
  );
}

/** The last message of a conversation, decrypted on this device. */
function Preview({ kind, message }: { kind: "dm" | "team"; message: ChatMessage | TeamMessage }) {
  const state = useMessageState(kind, message);
  const icon = state?.status === "ok" ? payloadIcon(state.payload) : state && state.status !== "pending" ? "lock" : null;
  return (
    <>
      {icon && (
        <span className="material-symbols-rounded" style={{ fontSize: 14, verticalAlign: -2, marginRight: 3 }}>
          {icon}
        </span>
      )}
      {statePreview(state, message.body)}
    </>
  );
}

function useTeammates(myId: string): TeamMember[] {
  const { team } = useTeam();
  return team?.members.filter((m) => m.id !== myId) ?? [];
}
