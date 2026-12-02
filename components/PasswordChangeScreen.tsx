"use client";

import { useState, type FormEvent } from "react";
import { api, errorMessage } from "@/lib/client/api";
import { handOverPassword } from "@/lib/client/e2ee/handoff";
import { useSession, useUser } from "@/lib/client/session";
import Avatar from "./ui/Avatar";
import ui from "./ui/ui.module.css";
import styles from "./LoginScreen.module.css";
import { useT } from "@/lib/i18n/react";

/**
 * Shown instead of the messenger after the password was reset from the CLI
 * (npm run admin -- reset-password): the temporary one has to be replaced before anything else works
 * (the server refuses every other request until then).
 */
export default function PasswordChangeScreen() {
  const user = useUser();
  const { refresh, logout } = useSession();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const t = useT();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (next !== confirm) return setError(t("auth.newMismatch"));
    setBusy(true);
    setError(null);
    try {
      await api("/api/auth/password", { body: { current, next } });
      // encryption keys are still wrapped under the old password: the messenger will offer to recover them
      handOverPassword(next, user.id);
      await refresh();
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  };

  return (
    <div className={styles.screen}>
      <form className={styles.card} onSubmit={submit}>
        <div className={styles.lockUser}>
          <span className={styles.bigAvatar}>
            <Avatar id={user.id} name={user.username} />
          </span>
          <div className="title-lg">{t("auth.chooseNew")}</div>
          <div className={`body-sm ${ui.muted}`} style={{ textAlign: "center" }}>
            {t.rich("auth.resetBy", { username: user.username }, { b: (c) => <b>{c}</b> })}
          </div>
        </div>
        <label className={ui.field}>
          <span className={ui.label}>{t("auth.temporary")}</span>
          <input className={ui.input} type="password" value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" autoFocus />
        </label>
        <label className={ui.field}>
          <span className={ui.label}>{t("auth.newPassword")}</span>
          <input className={ui.input} type="password" value={next} onChange={(e) => setNext(e.target.value)} autoComplete="new-password" maxLength={128} />
        </label>
        <label className={ui.field}>
          <span className={ui.label}>{t("auth.confirmNew")}</span>
          <input className={ui.input} type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" maxLength={128} />
        </label>
        {error && (
          <div className={ui.error} role="alert">
            <span className="material-symbols-rounded">error</span>
            {error}
          </div>
        )}
        <button type="submit" className={`${ui.btn} ${ui.primary} ${styles.submit}`} disabled={busy || !current || !next || !confirm}>
          {busy ? t("auth.saving") : t("auth.saveContinue")}
        </button>
        <button type="button" className={styles.switchUser} onClick={() => logout()}>
          {t("auth.signOutInstead")}
        </button>
      </form>
    </div>
  );
}
