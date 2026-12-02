// Shared bits for the end-to-end suites: a cookie-keeping HTTP client and an SSE reader.

export const BASE = process.env.E2E_BASE ?? "http://localhost:3100";

let failures = 0;
export function ok(cond, label) {
  console.log(`${cond ? "PASS" : "FAIL"}  ${label}`);
  if (!cond) failures++;
}
export function done() {
  console.log(failures ? `\n${failures} FAILED` : "\nall passed");
  process.exit(failures ? 1 : 0);
}

export const wait = (ms) => new Promise((r) => setTimeout(r, ms));

/** A browser-like client: keeps its session cookie and sends a same-origin Origin header. */
export function client() {
  let cookie = "";
  return {
    get cookie() {
      return cookie;
    },
    async req(path, body, opts = {}) {
      const method = opts.method ?? (body === undefined ? "GET" : "POST");
      const res = await fetch(BASE + path, {
        method,
        headers: {
          ...(body !== undefined ? { "Content-Type": opts.contentType ?? "application/json" } : {}),
          ...(method !== "GET" ? { Origin: opts.origin ?? BASE } : {}),
          ...(cookie ? { Cookie: cookie } : {}),
          ...(opts.headers ?? {}),
        },
        body: body === undefined ? undefined : typeof body === "string" || body instanceof Uint8Array ? body : JSON.stringify(body),
      });
      const set = res.headers.get("set-cookie");
      if (set) cookie = set.split(";")[0];
      const text = await res.text();
      let data = {};
      try {
        data = JSON.parse(text);
      } catch {}
      return { status: res.status, data, text, set };
    },
    /** Opens /api/events and collects every event into `events`. */
    async stream() {
      const ctrl = new AbortController();
      const res = await fetch(BASE + "/api/events", { headers: { Cookie: cookie }, signal: ctrl.signal });
      const s = { status: res.status, events: [], ended: false, close: () => ctrl.abort() };
      const reader = res.body.getReader();
      const dec = new TextDecoder();
      let buf = "";
      (async () => {
        try {
          for (;;) {
            const { value, done } = await reader.read();
            if (done) break;
            buf += dec.decode(value, { stream: true });
            let i;
            while ((i = buf.indexOf("\n\n")) >= 0) {
              const chunk = buf.slice(0, i);
              buf = buf.slice(i + 2);
              const ev = /^event: (.*)$/m.exec(chunk)?.[1];
              const data = /^data: (.*)$/m.exec(chunk)?.[1];
              if (ev) s.events.push({ event: ev, data: JSON.parse(data) });
            }
          }
        } catch {}
        s.ended = true;
      })();
      return s;
    },
  };
}

/** A short random suffix so suites never collide with existing accounts. */
export const suffix = () => Date.now().toString(36).slice(-5) + Math.random().toString(36).slice(2, 4);
