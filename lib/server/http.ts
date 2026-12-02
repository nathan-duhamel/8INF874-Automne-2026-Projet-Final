import "server-only";
import { NextResponse } from "next/server";

export class HttpError extends Error {
  constructor(
    public status: number,
    message: string,
    /** Machine-readable reason the client can act on (e.g. "LOCKED"). */
    public code?: string,
    /** Extra JSON fields for the client (e.g. the current device list on a mismatch). */
    public extra?: Record<string, unknown>
  ) {
    super(message);
  }
}

type Handler<C> = (req: Request, ctx: C) => Promise<Response>;

/**
 * Wraps a route handler with the checks every endpoint needs:
 * - state-changing requests must come from our own origin (CSRF), and
 * - HttpErrors become JSON `{ error }` responses; anything else is a 500
 *   that doesn't leak internals to the client.
 */
export function route<C = unknown>(handler: Handler<C>): Handler<C> {
  return async (req, ctx) => {
    try {
      if (req.method !== "GET" && req.method !== "HEAD") assertSameOrigin(req);
      return await handler(req, ctx);
    } catch (err) {
      if (err instanceof HttpError) {
        return NextResponse.json(
          { ...err.extra, error: err.message, ...(err.code ? { code: err.code } : {}) },
          { status: err.status }
        );
      }
      console.error(err);
      return NextResponse.json({ error: "Internal server error" }, { status: 500 });
    }
  };
}

function assertSameOrigin(req: Request) {
  const origin = req.headers.get("origin");
  const host = req.headers.get("x-forwarded-host") ?? req.headers.get("host");
  if (!origin || !host) throw new HttpError(403, "Missing origin");
  let originHost: string;
  try {
    originHost = new URL(origin).host;
  } catch {
    throw new HttpError(403, "Bad origin");
  }
  if (originHost !== host) throw new HttpError(403, "Cross-origin request blocked");
}

const MAX_BODY_BYTES = 16_384;

/**
 * Parses a JSON body. Requiring application/json (exactly, not just "contains")
 * also means a plain HTML form or a "simple" fetch from another site can't
 * submit to us without a CORS preflight, on top of the Origin check.
 */
export async function readJson(req: Request, max = MAX_BODY_BYTES): Promise<Record<string, unknown>> {
  const type = req.headers.get("content-type")?.split(";")[0].trim().toLowerCase();
  if (type !== "application/json") throw new HttpError(415, "Expected application/json");
  if (Number(req.headers.get("content-length") ?? 0) > max) throw new HttpError(413, "Request body too large");
  const text = new TextDecoder().decode(await readCapped(req, max));
  try {
    const parsed = JSON.parse(text || "{}");
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new Error();
    return parsed as Record<string, unknown>;
  } catch {
    throw new HttpError(400, "Invalid JSON body");
  }
}

export function str(body: Record<string, unknown>, key: string): string {
  const v = body[key];
  if (typeof v !== "string") throw new HttpError(400, `"${key}" is required`);
  return v;
}

/**
 * Reads a raw upload. Like readJson, the Content-Type must be one of `types`
 * exactly: none of them can be sent cross-site without a CORS preflight.
 */
export async function readUpload(req: Request, types: string[], max: number): Promise<{ type: string; data: Buffer }> {
  const type = req.headers.get("content-type")?.split(";")[0].trim().toLowerCase() ?? "";
  if (!types.includes(type)) throw new HttpError(415, `Expected one of: ${types.join(", ")}`);
  if (Number(req.headers.get("content-length") ?? 0) > max) throw new HttpError(413, "File too large");
  const data = await readCapped(req, max);
  if (data.length === 0) throw new HttpError(400, "Empty upload");
  return { type, data };
}

/** Reads a body but stops (and rejects) as soon as it passes `max` bytes, so a
 *  huge upload can't be buffered into memory first. */
async function readCapped(req: Request, max: number): Promise<Buffer> {
  if (!req.body) return Buffer.alloc(0);
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel().catch(() => {});
      throw new HttpError(413, "Request body too large");
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
}

/**
 * Which proxy headers to believe, from the TRUST_PROXY setting:
 * - "cloudflare": Cloudflare (Tunnel/proxy) sets CF-Connecting-IP; clients can't forge it through Cloudflare.
 * - "true": one reverse proxy (nginx, Caddy...) that appends the client to X-Forwarded-For; we take the last entry.
 * - unset: no proxy. Next.js puts the socket address in X-Forwarded-For, but only when the client
 *   didn't send one, so this value can be forged. Rate limits therefore also use global and
 *   per-account buckets that don't depend on it.
 */
const TRUST_PROXY = (process.env.TRUST_PROXY ?? "").toLowerCase();

export function clientIp(req: Request): string {
  if (TRUST_PROXY === "cloudflare") return req.headers.get("cf-connecting-ip") ?? "unknown";
  const chain = (req.headers.get("x-forwarded-for") ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  if (TRUST_PROXY === "true" || TRUST_PROXY === "1") return chain.at(-1) ?? "unknown";
  return chain[0] ?? "unknown";
}

/** Whether the browser reached us over HTTPS (directly or through the proxy). */
export function isHttps(headers: Headers): boolean {
  if (process.env.COOKIE_SECURE === "1") return true;
  if (process.env.COOKIE_SECURE === "0") return false;
  return headers.get("x-forwarded-proto")?.split(",")[0].trim() === "https";
}
