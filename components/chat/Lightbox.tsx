"use client";

import { useEffect, useRef, useState } from "react";
import { attachmentUrl, saveAttachment } from "@/lib/client/e2ee/files";
import type { Attachment } from "@/lib/e2ee/content";
import { fileSize } from "./Attachments";
import styles from "./chat.module.css";
import { useT } from "@/lib/i18n/react";

/**
 * Full-pane image viewer: every picture of the conversation, <-/-> to move
 * between them, click to zoom to full size, Esc to close.
 */
export default function Lightbox({ images, index, onIndex, onClose }: { images: Attachment[]; index: number; onIndex: (i: number) => void; onClose: () => void }) {
  const att = images[index];
  const [url, setUrl] = useState<string | null>(null);
  const [zoom, setZoom] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const t = useT();

  useEffect(() => {
    setUrl(null);
    setZoom(false);
    let live = true;
    attachmentUrl(att).then((u) => live && setUrl(u), () => {});
    return () => {
      live = false;
    };
  }, [att]);

  useEffect(() => root.current?.focus(), []);

  return (
    <div
      ref={root}
      className={styles.lightbox}
      tabIndex={-1}
      role="dialog"
      aria-modal="true"
      aria-label={att.name}
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          e.stopPropagation();
          onClose();
        } else if (e.key === "ArrowLeft" && index > 0) onIndex(index - 1);
        else if (e.key === "ArrowRight" && index < images.length - 1) onIndex(index + 1);
      }}
    >
      <div className={styles.lightboxBar}>
        <span className={styles.fileText}>
          <span className={styles.fileName}>{att.name}</span>
          <span className={styles.fileSize}>
            {att.width && att.height ? `${att.width} x ${att.height} · ` : ""}
            {fileSize(att.size)}
            {images.length > 1 ? ` · ${index + 1} of ${images.length}` : ""}
          </span>
        </span>
        <button type="button" className={styles.lightboxBtn} onClick={() => onIndex(index - 1)} disabled={index === 0} aria-label={t("chat.att.previous")}>
          <span className="material-symbols-rounded">chevron_left</span>
        </button>
        <button type="button" className={styles.lightboxBtn} onClick={() => onIndex(index + 1)} disabled={index >= images.length - 1} aria-label={t("chat.att.next")}>
          <span className="material-symbols-rounded">chevron_right</span>
        </button>
        <button type="button" className={styles.lightboxBtn} onClick={() => void saveAttachment(att)} aria-label={t("chat.att.download")} title={t("chat.att.download")}>
          <span className="material-symbols-rounded">download</span>
        </button>
        <button type="button" className={styles.lightboxBtn} onClick={onClose} aria-label={t("chat.att.close")} title={t("chat.att.closeEsc")}>
          <span className="material-symbols-rounded">close</span>
        </button>
      </div>
      <div className={styles.lightboxStage} data-zoom={zoom || undefined} onClick={(e) => e.target === e.currentTarget && onClose()}>
        {url ? <img key={url} src={url} alt={att.name} onClick={() => setZoom((z) => !z)} draggable={false} /> : <span className={styles.spinner} />}
      </div>
    </div>
  );
}
