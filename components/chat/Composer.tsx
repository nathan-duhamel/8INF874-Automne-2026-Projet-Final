"use client";

import { useEffect, useLayoutEffect, useRef, useState, type ClipboardEvent, type KeyboardEvent, type RefObject } from "react";
import ui from "@/components/ui/ui.module.css";
import chat from "@/components/messenger/ChatView.module.css";
import { errorMessage } from "@/lib/client/api";
import { discardDraft, prepareFile, type Draft } from "@/lib/client/e2ee/files";
import { mmss, useVoiceRecorder } from "@/lib/client/voice";
import { MAX_ATTACHMENTS, MAX_TEXT_LENGTH } from "@/lib/e2ee/content";
import { fileIcon } from "./Attachments";
import styles from "./chat.module.css";
import { useT } from "@/lib/i18n/react";

type Props = {
  value: string;
  onChange: (value: string) => void;
  onSend: (text: string, drafts: Draft[]) => void;
  placeholder: string;
  inputRef: RefObject<HTMLTextAreaElement | null>;
  /** The conversation pane: files dropped anywhere on it are attached. */
  dropTarget: RefObject<HTMLElement | null>;
  /** Shown instead of the input when sending isn't possible (e.g. the contact's key changed). */
  blocked?: string | null;
  error?: string | null;
};

/** Text, attachments (button, drag & drop, paste) and voice messages. */
export default function Composer({ value, onChange, onSend, placeholder, inputRef, dropTarget, blocked, error }: Props) {
  const [drafts, setDrafts] = useState<Draft[]>([]);
  const t = useT();
  const [localError, setLocalError] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const voice = useVoiceRecorder();
  const draftsRef = useRef(drafts);
  draftsRef.current = drafts;

  useEffect(() => () => draftsRef.current.forEach(discardDraft), []);

  const addFiles = async (files: File[]) => {
    setLocalError(null);
    const room = MAX_ATTACHMENTS - draftsRef.current.length;
    if (files.length > room) setLocalError(t("chat.composer.tooMany", { max: MAX_ATTACHMENTS }));
    for (const f of files.slice(0, Math.max(0, room))) {
      try {
        const d = await prepareFile(f);
        setDrafts((list) => (list.length < MAX_ATTACHMENTS ? [...list, d] : list));
      } catch (err) {
        setLocalError(errorMessage(err));
      }
    }
    inputRef.current?.focus();
  };

  // drag & drop onto the whole conversation
  useEffect(() => {
    const el = dropTarget.current;
    if (!el || blocked) return;
    let depth = 0;
    const hasFiles = (e: DragEvent) => !!e.dataTransfer?.types.includes("Files");
    const enter = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      depth++;
      setDragging(true);
    };
    const over = (e: DragEvent) => hasFiles(e) && e.preventDefault();
    const leave = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      depth = Math.max(0, depth - 1);
      if (!depth) setDragging(false);
    };
    const drop = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      depth = 0;
      setDragging(false);
      void addFiles([...(e.dataTransfer?.files ?? [])]);
    };
    el.addEventListener("dragenter", enter);
    el.addEventListener("dragover", over);
    el.addEventListener("dragleave", leave);
    el.addEventListener("drop", drop);
    return () => {
      el.removeEventListener("dragenter", enter);
      el.removeEventListener("dragover", over);
      el.removeEventListener("dragleave", leave);
      el.removeEventListener("drop", drop);
    };
    // addFiles only reads refs and setters
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dropTarget, blocked]);

  const onPaste = (e: ClipboardEvent<HTMLTextAreaElement>) => {
    const files = [...e.clipboardData.files];
    if (files.length) {
      e.preventDefault();
      void addFiles(files);
    }
  };

  const tooLong = value.length > MAX_TEXT_LENGTH;
  const canSend = (!!value.trim() || drafts.length > 0) && !tooLong;

  const submit = () => {
    if (!canSend) return;
    onSend(value.trim(), drafts);
    setDrafts([]);
    setLocalError(null);
  };

  const onKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
      e.preventDefault();
      submit();
    }
  };

  const sendVoice = async () => {
    const rec = await voice.stop();
    if (!rec) return;
    try {
      const d = await prepareFile(rec.file, { kind: "voice", duration: rec.duration, waveform: rec.waveform });
      onSend("", [d]);
    } catch (err) {
      setLocalError(errorMessage(err));
    }
  };

  // grow with the text, up to a few lines
  useLayoutEffect(() => {
    const el = inputRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 120)}px`;
  }, [value, inputRef]);

  // a short history of levels for the recording meter
  const [levels, setLevels] = useState<number[]>([]);
  useEffect(() => {
    if (!voice.recording) return setLevels([]);
    setLevels((l) => [...l.slice(-59), voice.level]);
  }, [voice.level, voice.recording]);

  const shownError = tooLong ? t("chat.composer.tooLong", { length: value.length, max: MAX_TEXT_LENGTH }) : (localError ?? voice.error ?? error);

  if (blocked) {
    return (
      <div className={chat.composer}>
        <div className={ui.error} role="status">
          <span className="material-symbols-rounded">gpp_maybe</span>
          {blocked}
        </div>
      </div>
    );
  }

  return (
    <form
      className={chat.composer}
      onSubmit={(e) => {
        e.preventDefault();
        submit();
      }}
    >
      {dragging && (
        <div className={styles.dropOverlay}>
          <span className="material-symbols-rounded">upload_file</span>
          <span className="title-md">{t("chat.composer.drop")}</span>
          <span className="body-sm">{t("chat.composer.dropHint")}</span>
        </div>
      )}
      {shownError && (
        <div className={ui.error} role="alert">
          <span className="material-symbols-rounded">error</span>
          {shownError}
        </div>
      )}
      {drafts.length > 0 && (
        <div className={styles.tray} aria-label={t("chat.composer.attachments")}>
          {drafts.map((d) => (
            <span
              key={d.key}
              className={styles.chip}
              style={d.kind === "image" && d.previewUrl ? { backgroundImage: `url("${d.previewUrl}")` } : d.thumb ? { backgroundImage: `url("${d.thumb}")` } : undefined}
              title={d.file.name}
            >
              {d.kind !== "image" && !d.thumb && (
                <>
                  <span className="material-symbols-rounded">{d.kind === "voice" ? "mic" : fileIcon(d.file.name, d.file.type)}</span>
                  <span className={styles.chipName}>{d.file.name}</span>
                </>
              )}
              {d.kind === "video" && <span className={`material-symbols-rounded ${styles.chipVideo}`}>videocam</span>}
              <button
                type="button"
                className={styles.chipRemove}
                aria-label={t("chat.composer.remove", { name: d.file.name })}
                onClick={() => {
                  discardDraft(d);
                  setDrafts((list) => list.filter((x) => x !== d));
                }}
              >
                <span className="material-symbols-rounded">close</span>
              </button>
            </span>
          ))}
        </div>
      )}

      {voice.recording ? (
        <div className={styles.recorder} role="status" aria-label={t("chat.composer.recording")}>
          <button type="button" className={ui.iconBtn} onClick={voice.cancel} aria-label={t("chat.composer.discardRecording")} title={t("chat.composer.discard")}>
            <span className="material-symbols-rounded">delete</span>
          </button>
          <span className={styles.recDot} />
          <span className={styles.recTime}>{mmss(voice.elapsed)}</span>
          <span className={styles.recLevel}>
            {levels.map((l, i) => (
              <span key={i} style={{ height: `${Math.max(10, l * 100)}%` }} />
            ))}
          </span>
          <button type="button" className={`${ui.iconBtn} ${chat.sendBtn}`} onClick={sendVoice} aria-label={t("chat.composer.sendVoice")} title={t("chat.composer.send")}>
            <span className="material-symbols-rounded">send</span>
          </button>
        </div>
      ) : (
        <div className={chat.inputRow}>
          <input
            ref={fileInput}
            type="file"
            multiple
            hidden
            onChange={(e) => {
              void addFiles([...(e.target.files ?? [])]);
              e.target.value = "";
            }}
          />
          <button type="button" className={`${ui.iconBtn} ${styles.composerBtn}`} onClick={() => fileInput.current?.click()} aria-label={t("chat.composer.attach")} title={t("chat.composer.attachHint")}>
            <span className="material-symbols-rounded">attach_file</span>
          </button>
          <textarea
            ref={inputRef}
            className={chat.input}
            value={value}
            onChange={(e) => {
              onChange(e.target.value);
              setLocalError(null);
            }}
            onKeyDown={onKeyDown}
            onPaste={onPaste}
            placeholder={placeholder}
            rows={1}
            aria-label={placeholder}
          />
          {canSend || value.trim() ? (
            <button type="submit" className={`${ui.iconBtn} ${chat.sendBtn}`} disabled={!canSend} aria-label={t("chat.composer.send")}>
              <span className="material-symbols-rounded">send</span>
            </button>
          ) : (
            <button type="button" className={`${ui.iconBtn} ${styles.composerBtn}`} onClick={voice.start} aria-label={t("chat.composer.record")} title={t("chat.composer.record")}>
              <span className="material-symbols-rounded">mic</span>
            </button>
          )}
        </div>
      )}
    </form>
  );
}
