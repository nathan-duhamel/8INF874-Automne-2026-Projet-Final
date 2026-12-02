import { trackSync } from "./sync";
import { translate } from "@/lib/i18n";
import { serverMessage } from "@/lib/i18n/server";

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    public code?: string,
    /** The whole error response (some carry more than a message, e.g. the current device list). */
    public data: Record<string, unknown> = {}
  ) {
    super(message);
  }
}

/** Fired when the server refuses a request because the session must change its password first. */
export const SESSION_CHECK_EVENT = "messenger:session-check";

/**
 * fetch() wrapper for our JSON API: sends/parses JSON and turns `{ error }` responses into ApiErrors.
 * A Blob body is uploaded as-is, with its own type as the Content-Type.
 *
 * Anything that changes something (not a GET) counts as syncing (lib/client/sync.ts),
 * unless it's `quiet`: background housekeeping the user didn't do.
 */
export function api<T>(
  path: string,
  init: { method?: string; body?: unknown; quiet?: boolean; headers?: Record<string, string> } = {}
): Promise<T> {
  const method = init.method ?? (init.body === undefined ? "GET" : "POST");
  const work = request<T>(path, method, init.body, init.headers);
  return method === "GET" || init.quiet ? work : trackSync(work);
}

async function request<T>(path: string, method: string, body: unknown, extra?: Record<string, string>): Promise<T> {
  const init = { body };
  const raw = init.body instanceof Blob;
  let res: Response;
  try {
    res = await fetch(path, {
      method,
      headers: { ...extra, ...(init.body === undefined ? {} : { "Content-Type": raw ? (init.body as Blob).type : "application/json" }) },
      body: init.body === undefined ? undefined : raw ? (init.body as Blob) : JSON.stringify(init.body),
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, translate("errors.unreachable"));
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (data.code === "PASSWORD_CHANGE_REQUIRED") {
      window.dispatchEvent(new Event(SESSION_CHECK_EVENT));
    }
    throw new ApiError(res.status, data.error ?? `Request failed (${res.status})`, data.code, data);
  }
  return data as T;
}

/**
 * What to tell the user about an error, in their language: the server's messages are translated
 * when lib/i18n/<lang>/server.ts knows them (the rest show as the server wrote them).
 */
export const errorMessage = (err: unknown) =>
  err instanceof ApiError ? serverMessage(err.message) : err instanceof Error ? err.message : translate("errors.generic");
