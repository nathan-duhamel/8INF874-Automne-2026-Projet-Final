"use client";

import { useCallback, useState } from "react";
import { errorMessage } from "@/lib/client/api";
import type { Attachment, MessagePayload } from "@/lib/e2ee/content";
import type { ChatMessage, TeamMessage } from "@/lib/types";
import type { Target } from "./engine";
import { discardDraft, uploadDraft, type Draft } from "./files";
import { useE2EE } from "./provider";

/** A message on its way: shown greyed out in the conversation until the server has it. */
export type PendingMessage = {
  tempId: number;
  text: string;
  drafts: Draft[];
  /** 0-1 over all attachments. */
  progress: number;
  stage: "encrypting" | "uploading" | "sending" | "failed";
  error?: string;
};

let nextTempId = -1;

/**
 * Sends end-to-end encrypted messages to `target`: uploads each attachment
 * (encrypted), then the message itself. Keeps the in-flight ones for display.
 */
export function useSecureSend(target: Target | null, onSent: (m: ChatMessage | TeamMessage) => void) {
  const { engine } = useE2EE();
  const [pending, setPending] = useState<PendingMessage[]>([]);

  const update = (tempId: number, patch: Partial<PendingMessage>) =>
    setPending((list) => list.map((p) => (p.tempId === tempId ? { ...p, ...patch } : p)));

  const run = useCallback(
    async (item: PendingMessage) => {
      if (!engine || !target) return;
      const { tempId, drafts } = item;
      try {
        const sizes = drafts.map((d) => d.file.size || 1);
        const total = sizes.reduce((a, b) => a + b, 0) || 1;
        const done = new Array(drafts.length).fill(0);
        const attachments: Attachment[] = [];
        for (let i = 0; i < drafts.length; i++) {
          update(tempId, { stage: "uploading" });
          attachments.push(
            await uploadDraft(drafts[i], target, (p) => {
              done[i] = p * sizes[i];
              update(tempId, { progress: done.reduce((a, b) => a + b, 0) / total });
            })
          );
        }
        update(tempId, { stage: "sending", progress: 1 });
        const payload: MessagePayload = { v: 1 };
        if (item.text) payload.text = item.text;
        if (attachments.length) payload.attachments = attachments;
        const message = await engine.send(target, payload, attachments.map((a) => a.id));
        drafts.forEach(discardDraft);
        setPending((list) => list.filter((p) => p.tempId !== tempId));
        onSent(message);
      } catch (err) {
        update(tempId, { stage: "failed", error: errorMessage(err) });
      }
    },
    [engine, target, onSent]
  );

  const send = useCallback(
    (text: string, drafts: Draft[]) => {
      const item: PendingMessage = { tempId: nextTempId--, text, drafts, progress: 0, stage: "encrypting" };
      setPending((list) => [...list, item]);
      void run(item);
    },
    [run]
  );

  const retry = useCallback(
    (tempId: number) => {
      const item = pending.find((p) => p.tempId === tempId);
      if (!item) return;
      const fresh = { ...item, stage: "encrypting" as const, progress: 0, error: undefined };
      update(tempId, fresh);
      void run(fresh);
    },
    [pending, run]
  );

  const discard = useCallback((tempId: number) => {
    setPending((list) => {
      list.find((p) => p.tempId === tempId)?.drafts.forEach(discardDraft);
      return list.filter((p) => p.tempId !== tempId);
    });
  }, []);

  return { pending, send, retry, discard };
}
