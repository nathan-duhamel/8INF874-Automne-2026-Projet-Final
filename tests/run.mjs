#!/usr/bin/env node
// Runs every test: the crypto unit tests, then the end-to-end suites against a
// throwaway production server with its own temporary databases.
//
//   npm run build && npm test
//
// To test a server that's already running instead: E2E_BASE=http://localhost:3000
// E2E_DB=data/messenger.db npm test   (it creates throwaway accounts there).
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const results = [];

function run(label, file, env = {}) {
  console.log(`\n== ${label} ==`);
  const r = spawnSync(process.execPath, ["--no-warnings", file], { cwd: root, stdio: "inherit", env: { ...process.env, ...env } });
  results.push({ label, ok: r.status === 0 });
}

const freePort = () =>
  new Promise((resolve) => {
    const srv = net.createServer().listen(0, () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });

async function waitFor(url, ms) {
  const until = Date.now() + ms;
  while (Date.now() < until) {
    try {
      if ((await fetch(url)).ok) return true;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  return false;
}

run("unit: end-to-end encryption (X3DH, Double Ratchet, archive)", "tests/unit/e2ee.test.mts");
run("unit: RSA scheme (RSA-OAEP + AES-GCM + RSA-PSS, attacks)", "tests/unit/rsa.test.mts");

let server;
let tmpDir;
let base = process.env.E2E_BASE;
let dbPath = process.env.E2E_DB;
let mediaDbPath = process.env.E2E_MEDIA_DB;

if (!base) {
  if (!fs.existsSync(path.join(root, ".next", "BUILD_ID"))) {
    console.error("\nNo production build found. Run `npm run build` first.");
    process.exit(1);
  }
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "messenger-e2e-"));
  dbPath = path.join(tmpDir, "test.db");
  mediaDbPath = path.join(tmpDir, "media.db");
  const port = await freePort();
  base = `http://localhost:${port}`;
  server = spawn(process.execPath, [path.join(root, "node_modules/next/dist/bin/next"), "start", "-p", String(port)], {
    cwd: root,
    env: { ...process.env, DATABASE_PATH: dbPath, MEDIA_DATABASE_PATH: mediaDbPath },
    stdio: ["ignore", "ignore", "inherit"],
  });
  if (!(await waitFor(base, 30_000))) {
    console.error("The test server didn't start in time.");
    server.kill();
    process.exit(1);
  }
}

const env = { E2E_BASE: base, E2E_DB: dbPath ?? "", E2E_MEDIA_DB: mediaDbPath ?? "" };
run("e2e: end-to-end encryption", "tests/e2e/e2ee.mjs", env);
run("e2e: password reset and key recovery", "tests/e2e/recovery.mjs", env);

server?.kill();
if (tmpDir) {
  // give Windows a moment to release the database file
  await new Promise((r) => setTimeout(r, 500));
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

console.log("\n== summary ==");
for (const r of results) console.log(`${r.ok ? "PASS" : "FAIL"}  ${r.label}`);
process.exit(results.every((r) => r.ok) ? 0 : 1);
