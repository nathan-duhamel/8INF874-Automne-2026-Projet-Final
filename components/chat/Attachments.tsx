"use client";

import { useCallback, useEffect, useRef, useState, type PointerEvent as ReactPointerEvent } from "react";
import ui from "@/components/ui/ui.module.css";
import { errorMessage } from "@/lib/client/api";
import { attachmentUrl, saveAttachment } from "@/lib/client/e2ee/files";
import { mmss } from "@/lib/client/voice";
import type { Attachment } from "@/lib/e2ee/content";
import styles from "./chat.module.css";

export { fileSize } from "@/lib/client/format";
import { fileSize } from "@/lib/client/format";
import { useT } from "@/lib/i18n/react";

/** A Material Symbols icon for a file, from its type or extension. */
export function fileIcon(name: string, mime: string): string {
  const ext = name.split(".").pop()?.toLowerCase() ?? "";
  if (mime.startsWith("image/")) return "image";
  if (mime.startsWith("video/")) return "movie";
  if (mime.startsWith("audio/")) return "music_note";
  if (mime === "application/pdf" || ext === "pdf") return "picture_as_pdf";
  if (["zip", "rar", "7z", "gz", "tar", "xz"].includes(ext)) return "folder_zip";
  if (["txt", "md", "log", "csv", "json", "xml", "yml", "yaml"].includes(ext)) return "description";
  if (["js", "ts", "py", "c", "cpp", "h", "java", "rs", "go", "sh", "html", "css"].includes(ext)) return "code";
  if (["doc", "docx", "odt", "rtf"].includes(ext)) return "article";
  if (["xls", "xlsx", "ods"].includes(ext)) return "table_chart";
  if (["ppt", "pptx", "odp"].includes(ext)) return "slideshow";
  return "draft";
}

/** Downloads + decrypts an attachment when `enabled` (or on demand via `load`). */
function useDecrypted(att: Attachment, enabled: boolean) {
  const [url, setUrl] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [progress, setProgress] = useState(0);
  const [loading, setLoading] = useState(false);
  const started = useRef(false);

  const load = useCallback(() => {
    if (started.current) return;
    started.current = true;
    setLoading(true);
    setError(null);
    attachmentUrl(att, setProgress)
      .then(setUrl, (err) => {
        started.current = false;
        setError(errorMessage(err));
      })
      .finally(() => setLoading(false));
  }, [att]);

  useEffect(() => {
    if (enabled) load();
  }, [enabled, load]);

  return { url, error, progress, loading, load };
}

/** True once the element has scrolled into view (so off-screen images aren't fetched). */
function useVisible<T extends Element>() {
  const ref = useRef<T>(null);
  const [visible, setVisible] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!el || visible) return;
    if (typeof IntersectionObserver === "undefined") return setVisible(true);
    const io = new IntersectionObserver((entries) => entries.some((e) => e.isIntersecting) && setVisible(true), { rootMargin: "200px" });
    io.observe(el);
    return () => io.disconnect();
  }, [visible]);
  return { ref, visible };
}

function ImageTile({ att, single, onOpen }: { att: Attachment; single: boolean; onOpen: () => void }) {
  const t = useT();
  const { ref, visible } = useVisible<HTMLButtonElement>();
  const { url, error, loading } = useDecrypted(att, visible);
  const ratio = att.width && att.height ? `${att.width} / ${att.height}` : undefined;
  return (
    <button
      ref={ref}
      type="button"
      className={styles.tile}
      style={single ? { aspectRatio: ratio, maxWidth: att.width ? Math.min(att.width, 320) : undefined } : undefined}
      onClick={() => url && onOpen()}
      aria-label={t("chat.att.openImage", { name: att.name })}
      title={att.name}
    >
      {!url && att.thumb && <span className={styles.blur} style={{ backgroundImage: `url("${att.thumb}")` }} />}
      {url && <img src={url} alt={att.name} draggable={false} />}
      {!url && (
        <span className={styles.tileOverlay}>
          {error ? (
            <span className={styles.roundBtn} title={error}>
              <span className="material-symbols-rounded">broken_image</span>
            </span>
          ) : (
            loading && <span className={styles.spinner} />
          )}
        </span>
      )}
    </button>
  );
}

function VideoTile({ att }: { att: Attachment }) {
  const t = useT();
  const [playing, setPlaying] = useState(false);
  const { url, error, progress, loading, load } = useDecrypted(att, false);
  const ratio = att.width && att.height ? `${att.width} / ${att.height}` : "16 / 9";

  if (url && playing) {
    return (
      <span className={styles.tile} style={{ aspectRatio: ratio, cursor: "default" }}>
        <video className={styles.videoPlayer} src={url} controls autoPlay playsInline />
      </span>
    );
  }
  return (
    <button
      type="button"
      className={styles.tile}
      style={{ aspectRatio: ratio, cursor: "pointer" }}
      onClick={() => {
        setPlaying(true);
        load();
      }}
      aria-label={t("chat.att.playVideo", { name: att.name })}
      title={att.name}
    >
      {att.thumb && <span className={styles.blur} style={{ backgroundImage: `url("${att.thumb}")`, filter: "blur(4px)" }} />}
      <span className={styles.tileOverlay}>
        {error ? (
          <span className={styles.roundBtn} title={error}>
            <span className="material-symbols-rounded">error</span>
          </span>
        ) : loading ? (
          <span className={styles.ring} style={{ ["--p" as string]: progress }} />
        ) : (
          <span className={styles.roundBtn}>
            <span className="material-symbols-rounded">play_arrow</span>
          </span>
        )}
      </span>
      {att.duration !== undefined && <span className={styles.tileBadge}>{mmss(att.duration)}</span>}
    </button>
  );
}

const SPEEDS = [1, 1.5, 2];

/** Voice messages (with their waveform) and audio files. Decrypts on first play. */
export function AudioPlayer({ att }: { att: Attachment }) {
  const t = useT();
  const voice = att.kind === "voice";
  const { url, error, loading, load } = useDecrypted(att, false);
  const audio = useRef<HTMLAudioElement>(null);
  const [playing, setPlaying] = useState(false);
  const [time, setTime] = useState(0);
  const [length, setLength] = useState(att.duration ?? 0);
  const [speed, setSpeed] = useState(1);
  const wantPlay = useRef(false);

  // Recordings from MediaRecorder (WebM) often report no duration until the end has been seen
  const onLoaded = () => {
    const a = audio.current;
    if (!a) return;
    if (Number.isFinite(a.duration) && a.duration > 0) setLength(a.duration);
    else {
      const fix = () => {
        a.removeEventListener("timeupdate", fix);
        if (Number.isFinite(a.duration)) setLength(a.duration);
        a.currentTime = 0;
        if (wantPlay.current) void a.play();
      };
      a.addEventListener("timeupdate", fix);
      a.currentTime = 1e7;
      return;
    }
    if (wantPlay.current) void a.play();
  };

  const toggle = () => {
    const a = audio.current;
    if (!url) {
      wantPlay.current = true;
      load();
      return;
    }
    if (!a) return;
    if (a.paused) void a.play();
    else a.pause();
  };

  const seek = (e: ReactPointerEvent<HTMLElement>) => {
    const a = audio.current;
    if (!a || !url || !length) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const frac = Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width));
    a.currentTime = frac * length;
    setTime(a.currentTime);
  };
  const onPointer = (e: ReactPointerEvent<HTMLElement>) => {
    if (e.type === "pointerdown") e.currentTarget.setPointerCapture(e.pointerId);
    if (e.type === "pointerdown" || e.buttons === 1) seek(e);
  };

  useEffect(() => {
    if (audio.current) audio.current.playbackRate = speed;
  }, [speed, url]);

  const frac = length ? Math.min(1, time / length) : 0;
  const bars = att.waveform?.length ? att.waveform : null;

  return (
    <div className={styles.audio}>
      {url && (
        <audio
          ref={audio}
          src={url}
          preload="auto"
          onLoadedMetadata={onLoaded}
          onPlay={() => setPlaying(true)}
          onPause={() => setPlaying(false)}
          onEnded={() => {
            setPlaying(false);
            setTime(0);
          }}
          onTimeUpdate={(e) => setTime(e.currentTarget.currentTime)}
        />
      )}
      <button type="button" className={styles.playBtn} onClick={toggle} disabled={loading} aria-label={playing ? t("chat.att.pause") : t("chat.att.play")} title={error ?? undefined}>
        <span className="material-symbols-rounded">{error ? "error" : loading ? "hourglass_top" : playing ? "pause" : "play_arrow"}</span>
      </button>
      <div className={styles.audioBody}>
        {voice && bars ? (
          <div className={styles.waveform} onPointerDown={onPointer} onPointerMove={onPointer} role="slider" aria-label={t("chat.att.seek")} aria-valuemin={0} aria-valuemax={Math.round(length)} aria-valuenow={Math.round(time)}>
            {bars.map((v, i) => (
              <span key={i} style={{ height: `${Math.max(12, v)}%` }} data-on={(i + 0.5) / bars.length <= frac || undefined} />
            ))}
          </div>
        ) : (
          <div className={styles.track} onPointerDown={onPointer} onPointerMove={onPointer} role="slider" aria-label={t("chat.att.seek")} aria-valuemin={0} aria-valuemax={Math.round(length)} aria-valuenow={Math.round(time)}>
            <span className={styles.trackFill} style={{ width: `${frac * 100}%` }} />
            <span className={styles.trackKnob} style={{ left: `${frac * 100}%` }} />
          </div>
        )}
        <div className={styles.audioMeta}>
          <span className={styles.audioName}>{voice ? t("chat.att.voice") : att.name}</span>
          <span>{playing || time > 0 ? `${mmss(time)} / ${mmss(length)}` : mmss(length)}</span>
        </div>
      </div>
      {voice && (
        <button type="button" className={styles.speed} onClick={() => setSpeed((s) => SPEEDS[(SPEEDS.indexOf(s) + 1) % SPEEDS.length])} aria-label={t("chat.att.speed")}>
          {speed}x
        </button>
      )}
    </div>
  );
}

export function FileCard({ att }: { att: Attachment }) {
  const t = useT();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const download = async () => {
    setBusy(true);
    setError(null);
    try {
      await saveAttachment(att);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className={styles.file}>
      <span className={styles.fileIcon}>
        <span className="material-symbols-rounded">{fileIcon(att.name, att.mime)}</span>
      </span>
      <span className={styles.fileText}>
        <span className={styles.fileName} title={att.name}>
          {att.name}
        </span>
        <span className={styles.fileSize}>{error ?? fileSize(att.size)}</span>
      </span>
      <button type="button" className={`${ui.iconBtn} ${styles.fileBtn}`} onClick={download} disabled={busy} aria-label={t("chat.att.downloadNamed", { name: att.name })} title={t("chat.att.download")}>
        <span className="material-symbols-rounded">{busy ? "hourglass_top" : error ? "refresh" : "download"}</span>
      </button>
    </div>
  );
}

/** Every attachment of a message: pictures and videos in a grid, then players and files. */
export function AttachmentList({ attachments, onOpenImage }: { attachments: Attachment[]; onOpenImage: (a: Attachment) => void }) {
  const visual = attachments.filter((a) => a.kind === "image" || a.kind === "video");
  const rest = attachments.filter((a) => a.kind !== "image" && a.kind !== "video");
  return (
    <>
      {visual.length > 0 && (
        <div className={styles.grid} data-count={visual.length}>
          {visual.map((a) =>
            a.kind === "image" ? (
              <ImageTile key={a.id} att={a} single={visual.length === 1} onOpen={() => onOpenImage(a)} />
            ) : (
              <VideoTile key={a.id} att={a} />
            )
          )}
        </div>
      )}
      {rest.map((a) => (a.kind === "voice" || a.kind === "audio" ? <AudioPlayer key={a.id} att={a} /> : <FileCard key={a.id} att={a} />))}
    </>
  );
}
