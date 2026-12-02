"use client";

import { useState, type FormEvent, type ReactNode } from "react";
import Sheet from "@/components/ui/Sheet";
import ui from "@/components/ui/ui.module.css";
import { errorMessage } from "@/lib/client/api";
import { useE2EE } from "@/lib/client/e2ee/provider";
import styles from "./chat.module.css";
import { useT } from "@/lib/i18n/react";

/**
 * Shows the chat once this device's encryption keys are open; until then, what's
 * needed: the password (once per device), the old password after an administrator
 * reset, or why it can't work here.
 */
export default function EncryptionGate({ children }: { children: ReactNode }) {
  const { status, error, unlock, recover, reset, retry } = useE2EE();
  const [password, setPassword] = useState("");
  const [current, setCurrent] = useState("");
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);
  const t = useT();

  if (status === "ready") return <>{children}</>;

  const run = async (e: FormEvent | null, fn: () => Promise<void>) => {
    e?.preventDefault();
    setBusy(true);
    setFormError(null);
    try {
      await fn();
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  let icon = "lock";
  let title = "";
  let body: ReactNode = null;

  if (status === "starting") {
    return (
      <div className={styles.gate}>
        <div className={styles.gateCard}>
          <span className={`${styles.gateIcon} ${styles.decrypting}`}>
            <span className="material-symbols-rounded">key</span>
          </span>
          <span className="body-md">{t("chat.gate.opening")}</span>
        </div>
      </div>
    );
  }
  if (status === "unsupported") {
    icon = "browser_not_supported";
    title = t("chat.gate.unsupported");
    body = <p className={`body-md ${ui.muted}`}>{t("chat.gate.unsupportedBody")}</p>;
  } else if (status === "error") {
    icon = "error";
    title = t("chat.gate.error");
    body = (
      <>
        <p className={`body-md ${ui.muted}`}>{error}</p>
        <button type="button" className={ui.btn} onClick={retry}>
          {t("chat.gate.retry")}
        </button>
      </>
    );
  } else if (status === "locked") {
    title = t("chat.gate.locked");
    body = (
      <form className={styles.gateForm} onSubmit={(e) => run(e, () => unlock(password))}>
        <p className={`body-sm ${ui.muted}`} style={{ margin: 0, textAlign: "center" }}>
          {t("chat.gate.lockedBody")}
        </p>
        <input className={ui.input} type="password" placeholder={t("chat.gate.password")} aria-label={t("chat.gate.password")} autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus />
        {formError && (
          <div className={ui.error}>
            <span className="material-symbols-rounded">error</span>
            {formError}
          </div>
        )}
        <button type="submit" className={`${ui.btn} ${ui.primary}`} disabled={!password || busy}>
          {busy ? t("chat.gate.unlocking") : t("chat.gate.unlock")}
        </button>
      </form>
    );
  } else if (status === "recover") {
    icon = "key_off";
    title = t("chat.gate.recover");
    body = (
      <form className={styles.gateForm} onSubmit={(e) => run(e, () => recover(password, current))}>
        <p className={`body-sm ${ui.muted}`} style={{ margin: 0, textAlign: "center" }}>
          {t.rich("chat.gate.recoverBody", {}, { b: (c) => <b>{c}</b> })}
        </p>
        <input className={ui.input} type="password" placeholder={t("chat.gate.previous")} aria-label={t("chat.gate.previous")} value={password} onChange={(e) => setPassword(e.target.value)} autoFocus />
        <input className={ui.input} type="password" placeholder={t("chat.gate.current")} aria-label={t("chat.gate.current")} autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} />
        {formError && (
          <div className={ui.error}>
            <span className="material-symbols-rounded">error</span>
            {formError}
          </div>
        )}
        <button type="submit" className={`${ui.btn} ${ui.primary}`} disabled={!password || !current || busy}>
          {busy ? t("chat.gate.recovering") : t("chat.gate.recoverButton")}
        </button>
        <button type="button" className={styles.linkBtn} onClick={() => setConfirmReset(true)} style={{ alignSelf: "center" }}>
          {t("chat.gate.forgot")}
        </button>
      </form>
    );
  }

  return (
    <div className={styles.gate}>
      <div className={styles.gateCard}>
        <span className={styles.gateIcon}>
          <span className="material-symbols-rounded">{icon}</span>
        </span>
        <span className="title-lg">{title}</span>
        {body}
      </div>
      <Sheet
        open={confirmReset}
        icon="restart_alt"
        title={t("chat.gate.resetTitle")}
        confirmLabel={t("chat.gate.resetConfirm")}
        danger
        busy={busy}
        onCancel={() => setConfirmReset(false)}
        onConfirm={() =>
          run(null, async () => {
            await reset(current);
            setConfirmReset(false);
          })
        }
      >
        {t("chat.gate.resetBody")}
        {!current && t("chat.gate.needCurrent")}
      </Sheet>
    </div>
  );
}
