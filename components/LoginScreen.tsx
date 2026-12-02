"use client";

import { useState, type FormEvent } from "react";
import { api, errorMessage } from "@/lib/client/api";
import { handOverPassword } from "@/lib/client/e2ee/handoff";
import { useSession } from "@/lib/client/session";
import type { SessionUser } from "@/lib/types";
import ui from "./ui/ui.module.css";
import styles from "./LoginScreen.module.css";
import { useLanguage, useT } from "@/lib/i18n/react";
import { LANGUAGES } from "@/lib/i18n";

type Mode = "login" | "register";

export default function LoginScreen() {
  const { setUser } = useSession();
  const t = useT();
  const { lang, setChoice } = useLanguage();
  const [mode, setMode] = useState<Mode>("login");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const switchMode = (next: Mode) => {
    setMode(next);
    setError(null);
    setConfirm("");
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    if (mode === "register" && password !== confirm) {
      setError(t("auth.mismatch"));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await api<{ user: SessionUser }>(`/api/auth/${mode}`, { body: { username, password } });
      // the password also unlocks (or sets up) this account's end-to-end encryption keys
      handOverPassword(password, res.user.id);
      setUser(res.user);
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  };

  return (
    <div className={styles.screen}>
      <div className={styles.clock}>
        <div className="headline-lg">{t("app.title")}</div>
        <div className="title-md">{t("app.tagline")}</div>
      </div>

      <form className={styles.card} onSubmit={submit} noValidate>
        <div className={styles.brand}>
          <span className="material-symbols-rounded">shield_lock</span>
          <span className="title-lg">CtrlEsc</span>
        </div>

        <div className={styles.tabs} role="tablist" data-mode={mode}>
          <span className={styles.pill} aria-hidden />
          <button
            type="button"
            role="tab"
            aria-selected={mode === "login"}
            className={mode === "login" ? styles.tabActive : styles.tab}
            onClick={() => switchMode("login")}
          >
            {t("auth.signIn")}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={mode === "register"}
            className={mode === "register" ? styles.tabActive : styles.tab}
            onClick={() => switchMode("register")}
          >
            {t("auth.createAccount")}
          </button>
        </div>

        <label className={ui.field}>
          <span className={ui.label}>{t("auth.username")}</span>
          <input
            className={ui.input}
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            autoFocus
            spellCheck={false}
            maxLength={20}
            required
          />
        </label>
        <label className={ui.field}>
          <span className={ui.label}>{t("auth.password")}</span>
          <input
            className={ui.input}
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete={mode === "login" ? "current-password" : "new-password"}
            maxLength={128}
            required
          />
        </label>
        {/* always rendered so it can slide open and shut; inert (unreachable) while shut */}
        <div className={`${styles.extra} ${mode === "register" ? styles.extraOpen : ""}`} inert={mode !== "register"}>
          <div className={styles.extraClip}>
            <div className={styles.extraBody}>
              <label className={ui.field}>
                <span className={ui.label}>{t("auth.confirmPassword")}</span>
                <input
                  className={ui.input}
                  type="password"
                  value={confirm}
                  onChange={(e) => setConfirm(e.target.value)}
                  autoComplete="new-password"
                  maxLength={128}
                  required={mode === "register"}
                />
              </label>
              <p className={`body-sm ${ui.faint} ${styles.hint}`}>
                {t("auth.rules")}
              </p>
            </div>
          </div>
        </div>

        {error && (
          <div className={ui.error} role="alert">
            <span className="material-symbols-rounded">error</span>
            {error}
          </div>
        )}

        <button type="submit" className={`${ui.btn} ${ui.primary} ${styles.submit}`} disabled={busy || !username || !password}>
          <span key={busy ? "busy" : mode} className={styles.submitLabel}>
            {busy ? t("auth.wait") : mode === "login" ? t("auth.signIn") : t("auth.createAccount")}
            {!busy && <span className="material-symbols-rounded">arrow_forward</span>}
          </span>
        </button>

        <div className={styles.languages} role="radiogroup" aria-label={t("auth.language")}>
          <span className="material-symbols-rounded" aria-hidden>translate</span>
          {LANGUAGES.map((l) => (
            <button key={l.id} type="button" role="radio" aria-checked={lang === l.id} lang={l.id} onClick={() => setChoice(l.id)}>
              {l.name}
            </button>
          ))}
        </div>
      </form>
    </div>
  );
}
