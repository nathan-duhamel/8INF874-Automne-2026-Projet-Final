"use client";

import type { MessageState } from "@/lib/client/e2ee/engine";
import type { Attachment } from "@/lib/e2ee/content";
import { AttachmentList } from "./Attachments";
import styles from "./chat.module.css";
import { useT } from "@/lib/i18n/react";

/** Whether a decrypted message is only pictures/videos (its bubble then loses its padding). */
export function isMediaOnly(state: MessageState | null): boolean {
  if (state?.status !== "ok") return false;
  const { text, attachments } = state.payload;
  return !text?.trim() && !!attachments?.length && attachments.every((a) => a.kind === "image" || a.kind === "video");
}

/** The text of a message, for "Copy message" and quoting. */
export function messageText(state: MessageState | null, legacyBody: string): string {
  if (!state) return legacyBody;
  return state.status === "ok" ? (state.payload.text ?? "") : "";
}

/**
 * What goes inside a message bubble: the decrypted text and attachments, or where
 * decryption stands. `state` is null for a message from before encryption existed.
 */
export default function MessageContent({
  state,
  legacyBody,
  onOpenImage,
  mine = false,
}: {
  state: MessageState | null;
  legacyBody: string;
  onOpenImage: (a: Attachment) => void;
  /** Sent by the viewer (changes how a deleted message is worded). */
  mine?: boolean;
}) {
  const t = useT();
  if (!state) {
    return (
      <span className={styles.text}>
        {legacyBody}
        <span className={styles.legacyMark} title={t("chat.message.legacy")}>
          <span className="material-symbols-rounded">lock_open</span>
        </span>
      </span>
    );
  }
  if (state.status === "deleted") {
    return (
      <span className={`${styles.status} ${styles.deleted}`}>
        <span className="material-symbols-rounded">block</span>
        {mine ? t("chat.message.deletedMine") : t("chat.message.deleted")}
      </span>
    );
  }
  if (state.status === "pending") {
    return (
      <span className={`${styles.status} ${styles.decrypting}`}>
        <span className="material-symbols-rounded">lock</span>
        {t("chat.message.decrypting")}
      </span>
    );
  }
  if (state.status === "unavailable") {
    return (
      <span className={styles.status} title={t("chat.message.unavailableHint")}>
        <span className="material-symbols-rounded">lock</span>
        {t("chat.message.unavailable")}
      </span>
    );
  }
  if (state.status === "failed") {
    return (
      <span className={styles.status}>
        <span className="material-symbols-rounded">gpp_bad</span>
        {state.reason}
      </span>
    );
  }
  const { text, attachments } = state.payload;
  return (
    <span className={styles.content}>
      {!!attachments?.length && <AttachmentList attachments={attachments} onOpenImage={onOpenImage} />}
      {!!text && <span className={styles.text}>{text}</span>}
    </span>
  );
}
