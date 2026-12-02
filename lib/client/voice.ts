"use client";
// Voice messages: records the microphone with MediaRecorder, and samples the level
// while recording so the message carries a waveform (no decoding needed later).

import { useCallback, useEffect, useRef, useState } from "react";
import { translate } from "@/lib/i18n";

export const MAX_VOICE_SECONDS = 5 * 60;
const BARS = 48;

/** The first container/codec this browser can record (Opus in WebM or Ogg; AAC in MP4 on Safari). */
function pickMime(): string {
  const options = ["audio/webm;codecs=opus", "audio/ogg;codecs=opus", "audio/mp4", "audio/webm"];
  return options.find((t) => typeof MediaRecorder !== "undefined" && MediaRecorder.isTypeSupported(t)) ?? "";
}

/** Squeezes level samples into `BARS` peaks, scaled to 0-100. */
function toWaveform(levels: number[]): number[] {
  if (!levels.length) return [];
  const out: number[] = [];
  const per = levels.length / BARS;
  for (let i = 0; i < BARS; i++) {
    const slice = levels.slice(Math.floor(i * per), Math.max(Math.floor((i + 1) * per), Math.floor(i * per) + 1));
    out.push(slice.length ? Math.max(...slice) : 0);
  }
  const peak = Math.max(...out, 0.01);
  return out.map((v) => Math.round((v / peak) * 100));
}

export type Recording = { file: File; duration: number; waveform: number[] };

type RecState = {
  recorder: MediaRecorder;
  stream: MediaStream;
  audio: AudioContext;
  chunks: Blob[];
  levels: number[];
  started: number;
  timer: ReturnType<typeof setInterval> | undefined;
  done?: (r: Recording | null) => void;
  cancelled: boolean;
};

export function useVoiceRecorder() {
  const [recording, setRecording] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const [level, setLevel] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const state = useRef<RecState | null>(null);

  const cleanup = useCallback(() => {
    const s = state.current;
    if (!s) return;
    clearInterval(s.timer);
    s.stream.getTracks().forEach((t) => t.stop());
    s.audio.close().catch(() => {});
    state.current = null;
    setRecording(false);
    setElapsed(0);
    setLevel(0);
  }, []);

  useEffect(() => () => {
    if (state.current) {
      state.current.cancelled = true;
      if (state.current.recorder.state !== "inactive") state.current.recorder.stop();
    }
    cleanup();
  }, [cleanup]);

  const start = useCallback(async () => {
    if (state.current) return;
    setError(null);
    if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === "undefined") {
      setError(translate("errors.voiceUnsupported"));
      return;
    }
    let stream: MediaStream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true } });
    } catch {
      setError(translate("errors.micDenied"));
      return;
    }
    const mime = pickMime();
    const recorder = new MediaRecorder(stream, mime ? { mimeType: mime, audioBitsPerSecond: 48_000 } : undefined);
    const audio = new AudioContext();
    const analyser = audio.createAnalyser();
    analyser.fftSize = 1024;
    audio.createMediaStreamSource(stream).connect(analyser);
    const buf = new Float32Array(analyser.fftSize);
    const s: RecState = { recorder, stream, audio, chunks: [], levels: [], started: Date.now(), cancelled: false, timer: undefined };
    s.timer = setInterval(() => {
      analyser.getFloatTimeDomainData(buf);
      let sum = 0;
      for (const v of buf) sum += v * v;
      const rms = Math.sqrt(sum / buf.length);
      s.levels.push(rms);
      setLevel(Math.min(1, rms * 4));
      const secs = (Date.now() - s.started) / 1000;
      setElapsed(secs);
      if (secs >= MAX_VOICE_SECONDS && recorder.state === "recording") recorder.stop();
    }, 100);
    recorder.ondataavailable = (e) => e.data.size && s.chunks.push(e.data);
    recorder.onstop = () => {
      const duration = (Date.now() - s.started) / 1000;
      const type = recorder.mimeType || mime || "audio/webm";
      const ext = type.includes("mp4") ? "m4a" : type.includes("ogg") ? "ogg" : "webm";
      const result =
        s.cancelled || !s.chunks.length || duration < 0.5
          ? null
          : {
              file: new File(s.chunks, `voice-message-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.${ext}`, { type: type.split(";")[0] }),
              duration,
              waveform: toWaveform(s.levels),
            };
      s.done?.(result);
      cleanup();
    };
    state.current = s;
    recorder.start(250);
    setRecording(true);
  }, [cleanup]);

  /** Stops and returns the recording (null if it was too short). */
  const stop = useCallback(
    () =>
      new Promise<Recording | null>((resolve) => {
        const s = state.current;
        if (!s) return resolve(null);
        s.done = resolve;
        if (s.recorder.state !== "inactive") s.recorder.stop();
        else resolve(null);
      }),
    []
  );

  const cancel = useCallback(() => {
    const s = state.current;
    if (!s) return;
    s.cancelled = true;
    if (s.recorder.state !== "inactive") s.recorder.stop();
    else cleanup();
  }, [cleanup]);

  return { recording, elapsed, level, error, setError, start, stop, cancel };
}

/** 75 -> "1:15" */
export function mmss(sec: number): string {
  if (!Number.isFinite(sec) || sec < 0) sec = 0;
  const m = Math.floor(sec / 60);
  const s = Math.floor(sec % 60);
  return `${m}:${String(s).padStart(2, "0")}`;
}
