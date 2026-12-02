"use client";

import { useCallback, useEffect, useState } from "react";
import ui from "@/components/ui/ui.module.css";
import settingsStyles from "@/components/settings/settings.module.css";
import { useConversations } from "@/lib/client/conversations";
import { useServerEvent } from "@/lib/client/realtime";
import { useSession, useUser } from "@/lib/client/session";
import { useT } from "@/lib/i18n/react";
import AccountSettings from "./AccountSettings";
import ChatView from "./ChatView";
import EncryptionSettings from "./EncryptionSettings";
import Inbox, { type Selection } from "./Inbox";
import TeamChatView from "./TeamChatView";
import TeamPanel from "./TeamPanel";
import styles from "./Messenger.module.css";

type Section = "account" | "encryption" | "team";
const SECTIONS: { id: Section; icon: string }[] = [
  { id: "account", icon: "account_circle" },
  { id: "encryption", icon: "encrypted" },
  { id: "team", icon: "groups" },
];

/** The whole app once signed in: the conversation list beside the open conversation, plus settings. */
export default function Messenger() {
  const me = useUser();
  const { refresh, logout } = useSession();
  const { totalUnread } = useConversations();
  const t = useT();
  const [selected, setSelected] = useState<Selection | null>(null);
  const [settings, setSettings] = useState<Section | null>(null);

  // team joined or left, or the password changed on another device: re-read the session
  useServerEvent("team", () => void refresh());
  useServerEvent("session", () => void refresh());

  // left the team (here or elsewhere): its chat can't stay open
  useEffect(() => {
    if (!me.teamId && selected?.kind === "team") setSelected(null);
  }, [me.teamId, selected]);

  useEffect(() => {
    document.title = totalUnread > 0 ? t("app.unreadTitle", { count: totalUnread }) : t("app.title");
  }, [totalUnread, t]);

  const openChat = useCallback((peer: { id: string; username: string }) => {
    setSelected({ kind: "dm", peer: { id: peer.id, username: peer.username } });
    setSettings(null);
  }, []);
  const openTeamChat = useCallback(() => {
    setSelected({ kind: "team" });
    setSettings(null);
  }, []);
  const back = useCallback(() => setSelected(null), []);

  // Escape closes the settings
  useEffect(() => {
    if (!settings) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setSettings(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [settings]);

  return (
    <div className={styles.app} data-open={selected ? "" : undefined}>
      <aside className={styles.sidebar}>
        <header className={styles.brand}>
          <span className={`material-symbols-rounded ${styles.logo}`}>shield_lock</span>
          <span className={styles.brandText}>
            <span className="title-md">{t("app.title")}</span>
            <span className={`label-sm ${ui.muted}`}>{t("app.tagline")}</span>
          </span>
          <button type="button" className={ui.iconBtn} onClick={() => setSettings("account")} aria-label={t("app.settings")} title={t("app.settings")}>
            <span className="material-symbols-rounded">settings</span>
          </button>
          <button type="button" className={ui.iconBtn} onClick={() => void logout()} aria-label={t("app.signOut")} title={t("app.signOut")}>
            <span className="material-symbols-rounded">logout</span>
          </button>
        </header>
        <div className={styles.inbox}>
          <Inbox selected={selected} openChat={openChat} openTeamChat={openTeamChat} />
        </div>
      </aside>

      <main className={styles.pane}>
        {selected?.kind === "dm" ? (
          <ChatView key={selected.peer.id} peerId={selected.peer.id} onBack={back} />
        ) : selected?.kind === "team" ? (
          <TeamChatView onBack={back} onOpenTeam={() => setSettings("team")} />
        ) : (
          <div className={styles.placeholder}>
            <span className={`material-symbols-rounded ${styles.placeholderIcon}`}>forum</span>
            <span className="title-lg">{t("app.pick")}</span>
            <span className={`body-md ${ui.muted}`}>{t("app.pickHint")}</span>
          </div>
        )}
      </main>

      {settings && (
        <div className={styles.backdrop} onMouseDown={(e) => e.target === e.currentTarget && setSettings(null)}>
          <div className={styles.dialog} role="dialog" aria-modal="true" aria-label={t("app.settings")}>
            <div className={settingsStyles.app}>
              <nav className={settingsStyles.sidebar}>
                {SECTIONS.map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    className={s.id === settings ? `${settingsStyles.navItem} ${settingsStyles.navActive}` : settingsStyles.navItem}
                    aria-current={s.id === settings || undefined}
                    onClick={() => setSettings(s.id)}
                  >
                    <span className="material-symbols-rounded">{s.icon}</span>
                    {t(`app.sections.${s.id}`)}
                  </button>
                ))}
              </nav>
              <div className={settingsStyles.main} key={settings}>
                <h2 className={`headline-sm ${settingsStyles.heading}`}>{t(`app.sections.${settings}`)}</h2>
                {settings === "account" && <AccountSettings />}
                {settings === "encryption" && <EncryptionSettings />}
                {settings === "team" && <TeamPanel openChat={openChat} openTeamChat={openTeamChat} />}
              </div>
            </div>
            <button type="button" className={`${ui.iconBtn} ${styles.close}`} onClick={() => setSettings(null)} aria-label={t("app.close")} title={t("app.close")}>
              <span className="material-symbols-rounded">close</span>
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
