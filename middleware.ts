import { NextResponse, type NextRequest } from "next/server";

/**
 * Content-Security-Policy with a fresh nonce per page load. Only scripts carrying
 * the nonce run (Next.js adds it to its own scripts), so injected markup can't
 * execute JavaScript even if an XSS bug ever slipped through React's escaping.
 * frame-ancestors stops clickjacking.
 */
export function middleware(req: NextRequest) {
  const nonce = btoa(crypto.randomUUID());
  const dev = process.env.NODE_ENV !== "production";
  const csp = [
    "default-src 'self'",
    // dev only: React Fast Refresh needs eval. wasm-unsafe-eval lets the Argon2id WASM
    // (hash-wasm, which wraps the encryption keys under the password) compile without allowing JS eval.
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic' 'wasm-unsafe-eval'${dev ? " 'unsafe-eval'" : ""}`,
    // inline style attributes are how React applies dynamic positions/colours
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data: blob:",
    // decrypted chat attachments (voice messages, audio, video) play from blob: URLs
    "media-src 'self' blob:",
    `connect-src 'self'${dev ? " ws: wss:" : ""}`,
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "object-src 'none'",
  ].join("; ");

  const requestHeaders = new Headers(req.headers);
  requestHeaders.set("x-nonce", nonce);
  // Next.js reads the nonce from this request header and applies it to its scripts
  requestHeaders.set("Content-Security-Policy", csp);

  const res = NextResponse.next({ request: { headers: requestHeaders } });
  res.headers.set("Content-Security-Policy", csp);
  return res;
}

export const config = {
  // pages only: API routes return JSON, uploads (/media) set their own locked-down CSP,
  // static assets don't need a nonce
  matcher: [
    {
      source: "/((?!api/|media/|_next/static|_next/image|favicon.ico).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
