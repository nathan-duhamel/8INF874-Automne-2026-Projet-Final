"use client";

import ui from "@/components/ui/ui.module.css";
import styles from "@/components/settings/settings.module.css";

/** A titled block of settings. */
export function Group({ title, action, children }: { title: string; action?: React.ReactNode; children: React.ReactNode }) {
  return (
    <section className={styles.group}>
      <div className={styles.groupHeader}>
        <span className={`label-md ${ui.muted}`}>{title}</span>
        {action}
      </div>
      <div className={styles.groupBody}>{children}</div>
    </section>
  );
}

export function Row({ icon, label, hint, children }: { icon: string; label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div className={styles.row}>
      <span className={`material-symbols-rounded ${styles.rowIcon}`}>{icon}</span>
      <span className={styles.rowText}>
        <span className="body-md">{label}</span>
        {hint && <span className={`body-sm ${ui.faint}`}>{hint}</span>}
      </span>
      <span className={styles.rowControl}>{children}</span>
    </div>
  );
}
