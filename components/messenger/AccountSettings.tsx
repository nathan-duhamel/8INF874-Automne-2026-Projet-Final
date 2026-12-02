"use client";

import { useState, type FormEvent } from "react";
import CopyButton from "@/components/ui/CopyButton";
import Sheet from "@/components/ui/Sheet";
import ui from "@/components/ui/ui.module.css";
import { api, errorMessage } from "@/lib/client/api";
import { useE2EE } from "@/lib/client/e2ee/provider";
import { useSession, useUser } from "@/lib/client/session";
import styles from "@/components/settings/settings.module.css";
import { Group, Row } from "@/components/settings/parts";
import { useT } from "@/lib/i18n/react";

/** Username and ID, changing the password (which re-wraps the encryption keys), signing out everywhere. */
export default function AccountSettings() {
  const user = useUser();
  const { logout } = useSession();
  const { engine } = useE2EE();
  const t = useT();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [status, setStatus] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirmAll, setConfirmAll] = useState(false);

  const changePassword = async (e: FormEvent) => {
    e.preventDefault();
    if (next !== confirm) return setStatus({ ok: false, text: t("settings.account.mismatch") });
    setBusy(true);
    setStatus(null);
    try {
      // the encryption master key is re-wrapped under the new password, so message history stays readable
      const keyBackup = engine ? await engine.rewrap(next) : undefined;
      await api("/api/auth/password", { body: { current, next, keyBackup } });
      setStatus({ ok: true, text: t("settings.account.changed") });
      setCurrent("");
      setNext("");
      setConfirm("");
    } catch (err) {
      setStatus({ ok: false, text: errorMessage(err) });
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Group title={t("settings.account.profile")}>
        <Row icon="badge" label={t("settings.account.username")}>
          <span className="selectable">{user.username}</span>
        </Row>
        <Row icon="fingerprint" label={t("settings.account.userId")} hint={t("settings.account.userIdHint")}>
          <span className={`mono-body selectable ${styles.mono}`}>{user.id}</span>
          <CopyButton text={user.id} label={t("settings.account.copyId")} />
        </Row>
      </Group>

      <Group title={t("settings.account.changePassword")}>
        <form className={styles.form} onSubmit={changePassword}>
          <input className={ui.input} type="password" placeholder={t("settings.account.current")} aria-label={t("settings.account.current")} autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} />
          <input className={ui.input} type="password" placeholder={t("settings.account.newPlaceholder")} aria-label={t("settings.account.new")} autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} />
          <input className={ui.input} type="password" placeholder={t("settings.account.confirm")} aria-label={t("settings.account.confirm")} autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
          {status && (
            <div className={status.ok ? styles.success : ui.error} role="status">
              <span className="material-symbols-rounded">{status.ok ? "check_circle" : "error"}</span>
              {status.text}
            </div>
          )}
          <button type="submit" className={`${ui.btn} ${ui.primary} ${styles.formBtn}`} disabled={busy || !current || !next || !confirm}>
            {busy ? t("settings.account.saving") : t("settings.account.changePassword")}
          </button>
        </form>
      </Group>

      <Group title={t("settings.account.sessions")}>
        <Row icon="devices" label={t("settings.account.signOutAll")} hint={t("settings.account.signOutAllHint")}>
          <button type="button" className={`${ui.btn} ${ui.small} ${ui.danger}`} onClick={() => setConfirmAll(true)}>
            {t("settings.account.signOutAllButton")}
          </button>
        </Row>
      </Group>

      <Sheet
        open={confirmAll}
        icon="devices"
        title={t("settings.account.signOutAllTitle")}
        confirmLabel={t("settings.account.signOutAllButton")}
        danger
        onCancel={() => setConfirmAll(false)}
        onConfirm={() => logout({ everywhere: true })}
      >
        {t("settings.account.signOutAllBody", { username: user.username })}
      </Sheet>
    </>
  );
}
