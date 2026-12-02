"use client";

import { useState } from "react";
import Sheet from "@/components/ui/Sheet";
import ui from "@/components/ui/ui.module.css";
import { api, errorMessage } from "@/lib/client/api";
import { useE2EE } from "@/lib/client/e2ee/provider";
import { useServerEvent } from "@/lib/client/realtime";
import type { ChatMessage, TeamMessage } from "@/lib/types";
import { useT } from "@/lib/i18n/react";

/** The message as everyone sees it once deleted: no content left, just the marker. */
export function asDeleted<M extends ChatMessage | TeamMessage>(m: M, deletedAt: number): M {
  return { ...m, body: "", e2ee: null, deletedAt };
}

/** "Delete for everyone" for one chat window: confirmation, request, and live deletions. */
export function useDeleteMessage<M extends ChatMessage | TeamMessage>(
  kind: "dm" | "team",
  endpoint: (id: number) => string,
  update: (id: number, change: (m: M) => M) => void
) {
  const { engine } = useE2EE();
  const [target, setTarget] = useState<number | null>(null);
  const t = useT();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const apply = (id: number, deletedAt: number) => {
    update(id, (m) => asDeleted(m, deletedAt));
    engine?.forget(kind, id);
  };

  useServerEvent("message-deleted", (e) => {
    if (e.kind === kind) apply(e.id, e.deletedAt);
  });

  const confirm = async () => {
    if (target === null) return;
    setBusy(true);
    setError(null);
    try {
      const { message } = await api<{ message: M }>(endpoint(target), { method: "DELETE" });
      apply(message.id, message.deletedAt ?? Date.now());
      setTarget(null);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const sheet = (
    <Sheet
      open={target !== null}
      icon="delete"
      title={t("chat.delete.title")}
      confirmLabel={t("chat.delete.confirm")}
      danger
      busy={busy}
      onCancel={() => {
        setTarget(null);
        setError(null);
      }}
      onConfirm={confirm}
    >
      {t("chat.delete.body")}
      {error && (
        <div className={ui.error} role="alert" style={{ marginTop: 12 }}>
          <span className="material-symbols-rounded">error</span>
          {error}
        </div>
      )}
    </Sheet>
  );

  return { ask: (id: number) => setTarget(id), sheet };
}
