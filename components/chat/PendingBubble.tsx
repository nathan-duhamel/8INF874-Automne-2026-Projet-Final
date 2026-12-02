"use client";

import ui from "@/components/ui/ui.module.css";
import type { PendingMessage } from "@/lib/client/e2ee/send";
import styles from "./chat.module.css";
import { useT } from "@/lib/i18n/react";

const ICON: Record<PendingMessage["stage"], string> = { encrypting: "lock", uploading: "upload", sending: "send", failed: "error" };

/** A message on its way out: its text, its files, and how far along it is (or why it failed). */
export function PendingBubble({ item, onRetry, onDiscard }: { item: PendingMessage; onRetry: () => void; onDiscard: () => void }) {
  const t = useT();
  const icon = ICON[item.stage];
  const label = t(`chat.pending.${item.stage}`);
  const hasFiles = item.drafts.length > 0;
  return (
    <>
      {item.text && <span className={styles.text}>{item.text}</span>}
      {hasFiles && (
        <span className={styles.pendingInfo}>
          <span className="material-symbols-rounded">attach_file</span>
          {item.drafts.length === 1
            ? item.drafts[0].kind === "voice"
              ? t("chat.att.voice")
              : item.drafts[0].file.name
            : t("chat.pending.files", { count: item.drafts.length })}
        </span>
      )}
      <span className={styles.pendingInfo} role="status">
        <span className="material-symbols-rounded">{icon}</span>
        {item.stage === "failed" ? item.error ?? label : label}
        {item.stage === "uploading" && ` ${Math.round(item.progress * 100)}%`}
      </span>
      {hasFiles && item.stage === "uploading" && (
        <span className={styles.progress}>
          <span style={{ width: `${item.progress * 100}%` }} />
        </span>
      )}
      {item.stage === "failed" && (
        <span className={styles.failedActions}>
          <button type="button" className={`${ui.btn} ${ui.small}`} onClick={onRetry}>
            {t("chat.pending.retry")}
          </button>
          <button type="button" className={`${ui.btn} ${ui.small}`} onClick={onDiscard}>
            {t("chat.pending.discard")}
          </button>
        </span>
      )}
    </>
  );
}
