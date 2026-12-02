"use client";

import qrcode from "qrcode-generator";
import { useEffect, useMemo, useRef, useState } from "react";
import Avatar from "@/components/ui/Avatar";
import ui from "@/components/ui/ui.module.css";
import { errorMessage } from "@/lib/client/api";
import { useE2EE } from "@/lib/client/e2ee/provider";
import styles from "./chat.module.css";
import { useT } from "@/lib/i18n/react";
import { translate } from "@/lib/i18n";

type Person = { id: string; username: string };

/** The QR code of a safety number: the other person can scan it, or compare it by eye. */
function QrCode({ text }: { text: string }) {
  const path = useMemo(() => {
    const qr = qrcode(0, "M");
    qr.addData(text);
    qr.make();
    const n = qr.getModuleCount();
    let d = "";
    for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (qr.isDark(r, c)) d += `M${c} ${r}h1v1h-1z`;
    return { d, n };
  }, [text]);
  return (
    <div className={styles.qr}>
      <svg viewBox={`0 0 ${path.n} ${path.n}`} shapeRendering="crispEdges" role="img" aria-label={translate("chat.security.qr")}>
        <path d={path.d} fill="#000" />
      </svg>
    </div>
  );
}

function SafetyNumber({ person }: { person: Person }) {
  const t = useT();
  const { engine, version } = useE2EE();
  const [sn, setSn] = useState<{ digits: string; groups: string[] } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const contact = engine?.contact(person.id) ?? null;

  useEffect(() => {
    if (!engine) return;
    setSn(null);
    setError(null);
    engine.safetyNumber(person.id).then(setSn, (err) => setError(errorMessage(err)));
  }, [engine, person.id]);

  void version; // re-render when the keyring changes
  const verified = !!contact?.verified && !contact.changedAt;

  const toggle = async () => {
    if (!engine) return;
    setBusy(true);
    try {
      await engine.setVerified(person.id, !verified);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  if (error) {
    return (
      <div className={ui.error}>
        <span className="material-symbols-rounded">error</span>
        {error}
      </div>
    );
  }
  if (!sn) return <div className={ui.empty}>{t("chat.security.computing")}</div>;
  return (
    <>
      {contact?.changedAt && (
        <div className={ui.error}>
          <span className="material-symbols-rounded">gpp_maybe</span>
          {t(contact.wasVerified ? "chat.security.changedVerified" : "chat.security.changed", { name: person.username })}
        </div>
      )}
      <div className={`${styles.safety} selectable`} aria-label={t("chat.security.number")}>
        {sn.groups.map((g, i) => (
          <span key={i}>{g}</span>
        ))}
      </div>
      <QrCode text={`CTRLESC-SN-1:${sn.digits}`} />
      <p className={`body-sm ${ui.muted}`} style={{ margin: 0 }}>
        {t("chat.security.compare", { name: person.username })}
      </p>
      <div style={{ display: "flex", alignItems: "center", gap: 12, justifyContent: "space-between" }}>
        {verified ? (
          <span className={styles.verified}>
            <span className="material-symbols-rounded">verified_user</span>
            {t("chat.security.verified")}
          </span>
        ) : (
          <span className={`body-sm ${ui.faint}`}>{t("chat.security.notVerified")}</span>
        )}
        <button type="button" className={`${ui.btn} ${verified ? "" : ui.primary}`} onClick={toggle} disabled={busy}>
          {verified ? t("chat.security.clear") : t("chat.security.mark")}
        </button>
      </div>
      {contact?.changedAt && !verified && (
        <button type="button" className={styles.linkBtn} onClick={() => engine?.acknowledgeChange(person.id)}>
          {t("chat.security.acknowledge")}
        </button>
      )}
    </>
  );
}

/** Encryption details of a conversation: one person's safety number, or the team's members to pick from. */
export default function SecurityPanel({ people, title, onClose }: { people: Person[]; title: string; onClose: () => void }) {
  const [selected, setSelected] = useState<Person | null>(people.length === 1 ? people[0] : null);
  const { engine, version } = useE2EE();
  const panel = useRef<HTMLDivElement>(null);
  const t = useT();
  useEffect(() => panel.current?.focus(), []);
  void version;

  return (
    <div
      className={styles.panelBackdrop}
      onPointerDown={(e) => e.target === e.currentTarget && onClose()}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          e.stopPropagation();
          onClose();
        }
      }}
    >
      <div ref={panel} tabIndex={-1} className={styles.panel} role="dialog" aria-modal="true" aria-label={title}>
        <div className={styles.panelHead}>
          {selected && people.length > 1 ? (
            <button type="button" className={ui.iconBtn} onClick={() => setSelected(null)} aria-label={t("chat.security.back")}>
              <span className="material-symbols-rounded">arrow_back</span>
            </button>
          ) : (
            <span className={`material-symbols-rounded`} style={{ color: "var(--primary)" }}>
              encrypted
            </span>
          )}
          <span className="title-md">{selected ? t("chat.security.with", { name: selected.username }) : title}</span>
          <button type="button" className={ui.iconBtn} onClick={onClose} aria-label={t("chat.security.close")}>
            <span className="material-symbols-rounded">close</span>
          </button>
        </div>
        {selected ? (
          <SafetyNumber person={selected} />
        ) : (
          <>
            <p className={`body-sm ${ui.muted}`} style={{ margin: 0 }}>
              {t("chat.security.intro")}
            </p>
            <div className={styles.memberList}>
              {people.length === 0 && <div className={ui.empty}>{t("chat.security.nobody")}</div>}
              {people.map((p) => {
                const c = engine?.contact(p.id);
                return (
                  <button key={p.id} type="button" className={styles.memberBtn} onClick={() => setSelected(p)}>
                    <Avatar id={p.id} name={p.username} small />
                    <span>{p.username}</span>
                    {c?.changedAt ? (
                      <span className="material-symbols-rounded" style={{ color: "var(--warning)" }} title={t("chat.security.codeChanged")}>
                        gpp_maybe
                      </span>
                    ) : c?.verified ? (
                      <span className="material-symbols-rounded" style={{ color: "var(--success)" }} title={t("chat.security.verified")}>
                        verified_user
                      </span>
                    ) : null}
                    <span className="material-symbols-rounded" style={{ color: "var(--ink-faint)" }}>
                      chevron_right
                    </span>
                  </button>
                );
              })}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
