/** Headers sent with every response (the CSP is per-request, in middleware.ts). */
const securityHeaders = [
  // no MIME sniffing: a JSON response can never be run as a script or page
  { key: "X-Content-Type-Options", value: "nosniff" },
  // older browsers that don't know CSP frame-ancestors: still no framing (clickjacking)
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "same-origin" },
  // the microphone is for voice messages in chat (this origin only)
  { key: "Permissions-Policy", value: "camera=(), microphone=(self), geolocation=(), payment=(), usb=()" },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
  // ignored by browsers over plain HTTP; once served over HTTPS, stay on HTTPS
  { key: "Strict-Transport-Security", value: "max-age=31536000" },
];

/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // don't advertise the framework
  poweredByHeader: false,
  // this demo lives inside the main repo: trace files from here, not from the repo root
  outputFileTracingRoot: __dirname,
  // native module - load it from node_modules at runtime instead of bundling it
  serverExternalPackages: ["better-sqlite3"],
  async headers() {
    return [
      { source: "/:path*", headers: securityHeaders },
      // API responses carry private data: never let a browser or proxy keep a copy
      { source: "/api/:path*", headers: [{ key: "Cache-Control", value: "no-store" }] },
    ];
  },
};

module.exports = nextConfig;
