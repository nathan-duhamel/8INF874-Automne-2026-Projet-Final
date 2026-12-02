"use client";

import { useCallback, useState, type FormEvent } from "react";
import Avatar from "@/components/ui/Avatar";
import { useContextMenu } from "@/components/ContextMenu";
import CopyButton from "@/components/ui/CopyButton";
import Sheet from "@/components/ui/Sheet";
import Loading from "@/components/ui/Loading";
import ui from "@/components/ui/ui.module.css";
import { api, errorMessage } from "@/lib/client/api";
import { useConversations } from "@/lib/client/conversations";
import { timeAgo } from "@/lib/client/format";
import { useSession, useUser } from "@/lib/client/session";
import { useTeam } from "@/lib/client/team";
import type { Team, TeamMember } from "@/lib/types";
import styles from "./TeamPanel.module.css";
import { useT } from "@/lib/i18n/react";

type Open = {
  openChat: (peer: { id: string; username: string }) => void;
  openTeamChat: () => void;
};

/** Create or join a team, or manage the one you're on (invite code, members, leaving). */
export default function TeamPanel({ openChat, openTeamChat }: Open) {
  const { refresh: refreshSession } = useSession();
  // shared with the inbox and the team chat: members and presence
  const { team, setTeam } = useTeam();
  const [error, setError] = useState<string | null>(null);
  const t = useT();

  /** Runs a team action and adopts the team it returns. */
  const act = useCallback(
    async (path: string, body: unknown = {}) => {
      setError(null);
      try {
        const res = await api<{ team: Team | null }>(path, { body });
        setTeam(res.team);
        refreshSession();
        return true;
      } catch (err) {
        setError(errorMessage(err));
        return false;
      }
    },
    [refreshSession, setTeam]
  );

  if (team === undefined) {
    return error ? <div className={ui.empty} style={{ height: "100%" }}>{error}</div> : <Loading fill label={t("team.loading")} />;
  }

  return (
    <div className={styles.app}>
      {error && (
        <div className={ui.error} role="alert">
          <span className="material-symbols-rounded">error</span>
          {error}
        </div>
      )}
      {team ? <TeamView team={team} act={act} openChat={openChat} openTeamChat={openTeamChat} /> : <NoTeam act={act} />}
    </div>
  );
}

type Act = (path: string, body?: unknown) => Promise<boolean>;

function NoTeam({ act }: { act: Act }) {
  const [name, setName] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState<"create" | "join" | null>(null);
  const t = useT();

  const submit = (kind: "create" | "join") => async (e: FormEvent) => {
    e.preventDefault();
    setBusy(kind);
    if (kind === "create") await act("/api/team", { name });
    else await act("/api/team/join", { code });
    setBusy(null);
  };

  return (
    <>
      <div className={styles.intro}>
        <span className={`material-symbols-rounded ${styles.introIcon}`}>groups</span>
        <div>
          <div className="title-lg">{t("team.none")}</div>
          <div className={`body-md ${ui.muted}`}>{t("team.noneHint")}</div>
        </div>
      </div>

      <div className={styles.choices}>
        <form className={`${ui.card} ${styles.choice}`} onSubmit={submit("create")}>
          <div className="title-md">{t("team.create")}</div>
          <p className={`body-sm ${ui.muted}`}>{t("team.createHint")}</p>
          <input
            className={ui.input}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t("team.name")}
            aria-label={t("team.name")}
            maxLength={32}
          />
          <button type="submit" className={`${ui.btn} ${ui.primary}`} disabled={name.trim().length < 3 || busy !== null}>
            <span className="material-symbols-rounded">add</span>
            {busy === "create" ? t("team.creating") : t("team.createButton")}
          </button>
        </form>

        <form className={`${ui.card} ${styles.choice}`} onSubmit={submit("join")}>
          <div className="title-md">{t("team.join")}</div>
          <p className={`body-sm ${ui.muted}`}>{t("team.joinHint")}</p>
          <input
            className={`${ui.input} ${ui.mono}`}
            value={code}
            onChange={(e) => setCode(e.target.value.toUpperCase())}
            placeholder={t("team.codePlaceholder")}
            aria-label={t("team.code")}
            spellCheck={false}
            maxLength={12}
          />
          <button type="submit" className={ui.btn} disabled={code.trim().length < 8 || busy !== null}>
            <span className="material-symbols-rounded">login</span>
            {busy === "join" ? t("team.joining") : t("team.joinButton")}
          </button>
        </form>
      </div>
    </>
  );
}

type Confirm = { kind: "leave" } | { kind: "invite" } | { kind: "kick"; id: string; name: string };

function TeamView({ team, act, openChat, openTeamChat }: { team: Team; act: Act } & Open) {
  const me = useUser();
  const { team: teamChat } = useConversations();
  const { menu } = useContextMenu();
  const t = useT();
  const isOwner = team.ownerId === me.id;
  const soleMember = team.members.length === 1;
  const [confirm, setConfirm] = useState<Confirm | null>(null);
  const [busy, setBusy] = useState(false);

  const runConfirm = async () => {
    if (!confirm) return;
    setBusy(true);
    if (confirm.kind === "leave") await act("/api/team/leave");
    else if (confirm.kind === "invite") await act("/api/team/invite");
    else await act("/api/team/kick", { userId: confirm.id });
    setBusy(false);
    setConfirm(null);
  };

  return (
    <>
      <div className={styles.teamHeader}>
        <div className={styles.teamBadge}>{team.name.slice(0, 1).toUpperCase()}</div>
        <div className={styles.teamTitle}>
          <div className="headline-sm">{team.name}</div>
          <div className={`body-sm ${ui.muted}`}>
            {t("team.count", { count: team.members.length, max: team.maxMembers, online: team.members.filter((m) => m.online).length })}
          </div>
        </div>
        <button type="button" className={`${ui.btn} ${ui.primary} ${styles.chatBtn}`} onClick={openTeamChat}>
          <span className="material-symbols-rounded">diversity_3</span>
          {t("team.chat")}
          {!!teamChat?.unread && <span className={styles.chatBadge}>{teamChat.unread}</span>}
        </button>
      </div>

      <div className={`${ui.card} ${styles.invite}`}>
        <div>
          <div className={`label-sm ${ui.muted}`}>{t("team.inviteCode")}</div>
          <div className={`mono-body selectable ${styles.code}`}>{team.inviteCode}</div>
        </div>
        <div className={styles.inviteActions}>
          <CopyButton text={team.inviteCode} label={t("team.copyCode")} />
          {isOwner && (
            <button
              type="button"
              className={ui.iconBtn}
              title={t("team.resetCodeHint")}
              aria-label={t("team.resetCode")}
              onClick={() => setConfirm({ kind: "invite" })}
            >
              <span className="material-symbols-rounded">refresh</span>
            </button>
          )}
        </div>
      </div>

      <div className={styles.members}>
        <div className={`label-md ${ui.muted}`}>{t("team.members")}</div>
        {team.members.map((m) => (
          <div
            key={m.id}
            className={styles.member}
            onDoubleClick={() => m.id !== me.id && openChat(m)}
            onContextMenu={menu([
              { type: "header", label: m.username },
              m.id !== me.id && { label: t("team.sendMessage"), icon: "chat", onSelect: () => openChat(m) },
              { label: t("team.copyId"), icon: "content_copy", onSelect: () => navigator.clipboard?.writeText(m.id) },
              isOwner && m.id !== me.id && { type: "separator" },
              isOwner &&
                m.id !== me.id && {
                  label: t("team.remove"),
                  icon: "person_remove",
                  danger: true,
                  onSelect: () => setConfirm({ kind: "kick", id: m.id, name: m.username }),
                },
            ])}
          >
            <Avatar id={m.id} name={m.username} online={m.online} />
            <div className={styles.memberText}>
              <span className="title-sm">
                {m.username}
                {m.id === me.id && <span className={ui.faint}>{t("team.you")}</span>}
              </span>
              <MemberStatus member={m} />
            </div>
            {m.isOwner && <span className={ui.chip}>{t("team.owner")}</span>}
            {m.id !== me.id && (
              <button type="button" className={ui.iconBtn} title={t("team.messageName", { name: m.username })} aria-label={t("team.messageName", { name: m.username })} onClick={() => openChat(m)}>
                <span className="material-symbols-rounded">chat</span>
              </button>
            )}
            {isOwner && m.id !== me.id && (
              <button
                type="button"
                className={ui.iconBtn}
                title={t("team.removeName", { name: m.username })}
                aria-label={t("team.removeName", { name: m.username })}
                onClick={() => setConfirm({ kind: "kick", id: m.id, name: m.username })}
              >
                <span className="material-symbols-rounded">person_remove</span>
              </button>
            )}
          </div>
        ))}
      </div>

      <div className={styles.footer}>
        <button type="button" className={`${ui.btn} ${ui.danger}`} onClick={() => setConfirm({ kind: "leave" })}>
          <span className="material-symbols-rounded">logout</span>
          {t("team.leave")}
        </button>
      </div>

      <Sheet
        open={confirm?.kind === "leave"}
        icon="logout"
        title={soleMember ? t("team.deleteTitle", { name: team.name }) : t("team.leaveTitle", { name: team.name })}
        confirmLabel={soleMember ? t("team.leaveDelete") : t("team.leave")}
        danger
        busy={busy}
        onConfirm={runConfirm}
        onCancel={() => setConfirm(null)}
      >
        {soleMember
          ? t("team.lastMember")
          : isOwner
            ? t("team.ownerLeaves")
            : t("team.rejoin")}
      </Sheet>
      <Sheet
        open={confirm?.kind === "invite"}
        icon="refresh"
        title={t("team.resetTitle")}
        confirmLabel={t("team.reset")}
        busy={busy}
        onConfirm={runConfirm}
        onCancel={() => setConfirm(null)}
      >
        {t("team.resetBody")}
      </Sheet>
      <Sheet
        open={confirm?.kind === "kick"}
        icon="person_remove"
        title={confirm?.kind === "kick" ? t("team.kickTitle", { name: confirm.name }) : ""}
        confirmLabel={t("team.kick")}
        danger
        busy={busy}
        onConfirm={runConfirm}
        onCancel={() => setConfirm(null)}
      >
        {t("team.kickBody")}
      </Sheet>
    </>
  );
}

/** "Online", or when they were last seen. */
function MemberStatus({ member }: { member: TeamMember }) {
  const t = useT();
  return (
    <span className={`body-sm ${styles.status} ${member.online ? styles.statusOnline : ""}`}>
      {member.online
        ? t("app.presence.online")
        : member.lastSeenAt
          ? t("app.presence.lastSeen", { time: timeAgo(member.lastSeenAt) })
          : t("app.presence.offline")}
    </span>
  );
}
