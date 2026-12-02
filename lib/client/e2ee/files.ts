"use client";
// Chat attachments: read what they are, encrypt them, upload them; and later
// download, check and decrypt them for display.
//
// A file is encrypted in the browser under its own random key before it's
// uploaded. The server stores opaque bytes; the key, name, type, size, pixel size,
// duration and waveform travel inside the (end-to-end encrypted) message.

import { ApiError } from "@/lib/client/api";
import { kindFor, MAX_ATTACHMENT_BYTES, openFile, sealFile, type Attachment, type AttachmentKind } from "@/lib/e2ee/content";
import type { Bytes } from "@/lib/e2ee/encoding";
import type { Target } from "./engine";
import { translate } from "@/lib/i18n";

/** A file picked (or recorded) but not sent yet. */
export type Draft = {
  key: string;
  file: File;
  kind: AttachmentKind;
  width?: number;
  height?: number;
  duration?: number;
  waveform?: number[];
  thumb?: string;
  /** A local object URL for the composer's preview (images and videos). */
  previewUrl?: string;
};

const IMAGE = /^image\/(png|jpeg|webp|gif|avif)$/;
const VIDEO = /^video\/(mp4|webm|ogg|quicktime)$/;
const AUDIO = /^audio\//;

let nextKey = 0;

function withTimeout<T>(p: Promise<T>, ms: number): Promise<T | undefined> {
  return Promise.race([p, new Promise<undefined>((r) => setTimeout(() => r(undefined), ms))]);
}

/** A tiny blurred preview: shown instantly while the real image downloads and decrypts. */
function thumbnail(source: CanvasImageSource, width: number, height: number): string | undefined {
  const scale = 24 / Math.max(width, height);
  const canvas = document.createElement("canvas");
  canvas.width = Math.max(1, Math.round(width * scale));
  canvas.height = Math.max(1, Math.round(height * scale));
  const ctx = canvas.getContext("2d");
  if (!ctx) return undefined;
  ctx.drawImage(source, 0, 0, canvas.width, canvas.height);
  const url = canvas.toDataURL("image/webp", 0.5);
  return url.startsWith("data:image/webp") ? url : canvas.toDataURL("image/jpeg", 0.5);
}

function mediaMetadata(file: File, tag: "video" | "audio"): Promise<{ el: HTMLVideoElement | HTMLAudioElement; url: string } | undefined> {
  const url = URL.createObjectURL(file);
  const el = document.createElement(tag);
  el.preload = "metadata";
  el.muted = true;
  return withTimeout(
    new Promise<{ el: HTMLVideoElement | HTMLAudioElement; url: string }>((resolve, reject) => {
      el.onloadedmetadata = () => resolve({ el, url });
      el.onerror = () => reject(new Error("unreadable"));
      el.src = url;
    }),
    5000
  ).catch(() => undefined);
}

/** Looks at a file to send: its kind, and whatever helps show it nicely on the other side. */
export async function prepareFile(file: File, forced?: Partial<Draft>): Promise<Draft> {
  if (file.size > MAX_ATTACHMENT_BYTES) throw new Error(`${file.name} is larger than ${MAX_ATTACHMENT_BYTES / 1024 / 1024} MB`);
  const mime = file.type || "application/octet-stream";
  const draft: Draft = { key: `att-${nextKey++}`, file, kind: "file", ...forced };
  if (forced?.kind) return draft;
  try {
    if (IMAGE.test(mime)) {
      const bitmap = await createImageBitmap(file);
      Object.assign(draft, { kind: "image", width: bitmap.width, height: bitmap.height, thumb: thumbnail(bitmap, bitmap.width, bitmap.height) });
      bitmap.close();
      draft.previewUrl = URL.createObjectURL(file);
    } else if (VIDEO.test(mime)) {
      draft.kind = "video";
      const meta = await mediaMetadata(file, "video");
      if (meta) {
        const v = meta.el as HTMLVideoElement;
        if (Number.isFinite(v.duration)) draft.duration = v.duration;
        draft.width = v.videoWidth || undefined;
        draft.height = v.videoHeight || undefined;
        // first frame as the preview
        await withTimeout(
          new Promise<void>((r) => {
            v.onseeked = () => r();
            v.currentTime = Math.min(0.5, (v.duration || 1) / 2);
          }),
          3000
        );
        if (v.videoWidth) draft.thumb = thumbnail(v, v.videoWidth, v.videoHeight);
        draft.previewUrl = meta.url;
      }
    } else if (AUDIO.test(mime)) {
      draft.kind = "audio";
      const meta = await mediaMetadata(file, "audio");
      if (meta) {
        if (Number.isFinite(meta.el.duration)) draft.duration = meta.el.duration;
        URL.revokeObjectURL(meta.url);
      }
    }
  } catch {
    draft.kind = "file"; // couldn't read it as media: send it as a plain file
  }
  return draft;
}

export function discardDraft(d: Draft) {
  if (d.previewUrl) URL.revokeObjectURL(d.previewUrl);
}

/** Encrypts and uploads one file; `onProgress` gets 0-1. Returns what goes into the message. */
export async function uploadDraft(d: Draft, target: Target, onProgress: (p: number) => void): Promise<Attachment> {
  const plain = new Uint8Array(await d.file.arrayBuffer()) as Bytes;
  const sealed = await sealFile(plain);
  const query = target.kind === "dm" ? `peer=${encodeURIComponent(target.peerId)}` : "team=1";
  const mediaId = await new Promise<string>((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", `/api/media/attachment?${query}`);
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    xhr.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded / e.total);
    xhr.onload = () => {
      let data: { mediaId?: string; error?: string; code?: string } = {};
      try {
        data = JSON.parse(xhr.responseText);
      } catch {}
      if (xhr.status === 201 && data.mediaId) resolve(data.mediaId);
      else reject(new ApiError(xhr.status, data.error ?? `Upload failed (${xhr.status})`, data.code));
    };
    xhr.onerror = () => reject(new ApiError(0, translate("errors.unreachable")));
    xhr.send(sealed.blob);
  });
  onProgress(1);
  const mime = d.file.type || "application/octet-stream";
  const att: Attachment = {
    id: mediaId,
    kind: kindFor(mime, d.kind),
    name: d.file.name || "file",
    mime,
    size: d.file.size,
    key: sealed.key,
    sha256: sealed.sha256,
  };
  for (const k of ["width", "height", "duration", "waveform", "thumb"] as const) {
    if (d[k] !== undefined) (att as Record<string, unknown>)[k] = d[k];
  }
  return att;
}

// ---------- viewing ----------

type Entry = { promise: Promise<string>; url?: string; at: number };
const cache = new Map<string, Entry>();
const CACHE_MAX = 60;

/** The kinds the browser may render inline get their real type; everything else is inert bytes. */
const inlineType = (a: Attachment) => (a.kind === "file" ? "application/octet-stream" : a.mime);

/**
 * Downloads, checks (SHA-256) and decrypts an attachment, and returns an object
 * URL for it. Kept in a small cache, so scrolling back doesn't download again.
 */
export function attachmentUrl(a: Attachment, onProgress?: (p: number) => void): Promise<string> {
  const hit = cache.get(a.id);
  if (hit) {
    hit.at = Date.now();
    return hit.promise;
  }
  const entry: Entry = { at: Date.now(), promise: Promise.resolve("") };
  entry.promise = (async () => {
    const plain = await downloadAttachment(a, onProgress);
    const url = URL.createObjectURL(new Blob([plain], { type: inlineType(a) }));
    entry.url = url;
    return url;
  })();
  entry.promise.catch(() => cache.delete(a.id));
  cache.set(a.id, entry);
  if (cache.size > CACHE_MAX) {
    const oldest = [...cache.entries()].sort((x, y) => x[1].at - y[1].at)[0];
    if (oldest) {
      cache.delete(oldest[0]);
      if (oldest[1].url) URL.revokeObjectURL(oldest[1].url);
    }
  }
  return entry.promise;
}

/** Downloads an attachment, checks it (SHA-256) and returns its decrypted bytes. */
export async function downloadAttachment(a: Attachment, onProgress?: (p: number) => void): Promise<Bytes> {
  const res = await fetch(`/media/${encodeURIComponent(a.id)}`, { credentials: "same-origin" });
  if (!res.ok || !res.body) throw new Error(res.status === 404 ? translate("errors.fileGone") : translate("errors.downloadFailed"));
  const total = Number(res.headers.get("content-length")) || 0;
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let got = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    got += value.length;
    if (total) onProgress?.(got / total);
  }
  const blob = new Uint8Array(got) as Bytes;
  let i = 0;
  for (const c of chunks) {
    blob.set(c, i);
    i += c.length;
  }
  return openFile(blob, a.key, a.sha256);
}

/** Saves a decrypted attachment to disk under its original name. */
export async function saveAttachment(a: Attachment) {
  const url = await attachmentUrl(a);
  const link = document.createElement("a");
  link.href = url;
  link.download = a.name;
  link.rel = "noopener";
  document.body.appendChild(link);
  link.click();
  link.remove();
}
