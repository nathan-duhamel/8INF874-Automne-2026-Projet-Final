"use client";

import { useEffect, useRef, type ReactNode } from "react";
import ui from "./ui.module.css";
import styles from "./Sheet.module.css";
import { useT } from "@/lib/i18n/react";

/**
 * A modal dialog that drops down over its window's content, like a macOS
 * sheet. Place it inside the app; it covers only that window.
 */
export default function Sheet({
  open,
  icon,
  title,
  children,
  confirmLabel,
  cancelLabel,
  danger,
  busy,
  onConfirm,
  onCancel,
  hideCancel,
}: {
  open: boolean;
  icon?: string;
  title: string;
  children?: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
  hideCancel?: boolean;
}) {
  const t = useT();
  confirmLabel ??= t("common.ok");
  cancelLabel ??= t("common.cancel");
  const confirmRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (open) confirmRef.current?.focus();
  }, [open]);

  if (!open) return null;
  return (
    <div
      className={styles.backdrop}
      onPointerDown={(e) => e.target === e.currentTarget && !busy && onCancel()}
      onKeyDown={(e) => {
        if (e.key === "Escape" && !busy) {
          e.stopPropagation();
          onCancel();
        }
      }}
    >
      <div className={styles.sheet} role="alertdialog" aria-modal="true" aria-label={title}>
        {icon && (
          <span className={`material-symbols-rounded ${styles.icon} ${danger ? styles.dangerIcon : ""}`}>{icon}</span>
        )}
        <div className="title-lg">{title}</div>
        {children && <div className={`body-md ${styles.body}`}>{children}</div>}
        <div className={styles.actions}>
          {!hideCancel && (
            <button type="button" className={ui.btn} onClick={onCancel} disabled={busy}>
              {cancelLabel}
            </button>
          )}
          <button
            ref={confirmRef}
            type="button"
            className={`${ui.btn} ${danger ? styles.dangerBtn : ui.primary}`}
            onClick={onConfirm}
            disabled={busy}
          >
            {busy ? t("common.working") : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
