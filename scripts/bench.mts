// Measures the cost of the RSA scheme against the elliptic-curve one (X25519 / Ed25519)
// the messenger uses: key generation, session key establishment, signatures, AES-GCM,
// a full packet, and sizes on the wire. Prints Markdown tables.
//
//   npm run bench            (add -- --quick for fewer iterations)
//
// Times are medians over N runs, in milliseconds, on this machine with Node's WebCrypto
// (OpenSSL). Every key is imported once beforehand, so we time the operation only.
import { utf8 } from "../lib/e2ee/encoding.ts";
import { randomBytes } from "../lib/e2ee/primitives.ts";
import { generateRsaIdentity, packetSize, RsaReceiver, RsaSender } from "../lib/e2ee/rsa.ts";

const quick = process.argv.includes("--quick");
const subtle = crypto.subtle;
const scale = (n: number) => (quick ? Math.max(2, Math.ceil(n / 5)) : n);

async function time(n: number, fn: () => Promise<unknown>): Promise<number> {
  await fn(); // warm-up
  const runs: number[] = [];
  for (let i = 0; i < n; i++) {
    const t = performance.now();
    await fn();
    runs.push(performance.now() - t);
  }
  runs.sort((a, b) => a - b);
  return runs[Math.floor(runs.length / 2)];
}
const ms = (x: number) => (x < 0.1 ? x.toFixed(3) : x < 10 ? x.toFixed(2) : x.toFixed(1));
const table = (head: string[], rows: (string | number)[][]) => {
  console.log(`| ${head.join(" | ")} |\n|${head.map(() => "---").join("|")}|`);
  for (const r of rows) console.log(`| ${r.join(" | ")} |`);
  console.log();
};

const rsaParams = (name: "RSA-OAEP" | "RSA-PSS", bits: number) => ({
  name,
  modulusLength: bits,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: "SHA-256",
});
const genRsa = (name: "RSA-OAEP" | "RSA-PSS", bits: number) =>
  subtle.generateKey(rsaParams(name, bits), false, name === "RSA-OAEP" ? ["encrypt", "decrypt"] : ["sign", "verify"]) as Promise<CryptoKeyPair>;
const genX = () => subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]) as Promise<CryptoKeyPair>;
const genEd = () => subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]) as Promise<CryptoKeyPair>;

console.log(`# Measurements (${quick ? "quick" : "full"} run, Node ${process.version}, ${process.platform}/${process.arch})\n`);

// ---------- key generation ----------

console.log("## Key generation (one key pair)\n");
const keygen = [
  ["RSA-2048", await time(scale(10), () => genRsa("RSA-PSS", 2048))],
  ["RSA-3072", await time(scale(5), () => genRsa("RSA-PSS", 3072))],
  ["RSA-4096", await time(scale(3), () => genRsa("RSA-PSS", 4096))],
  ["X25519", await time(scale(500), genX)],
  ["Ed25519", await time(scale(500), genEd)],
] as const;
table(["Algorithm", "Median (ms)"], keygen.map(([a, t]) => [a, ms(t)]));

// ---------- session key establishment ----------

console.log("## Establishing a 256-bit session key\n");
const aesKey = randomBytes(32);
const label = utf8("label");
const est: (string | number)[][] = [];
for (const bits of [2048, 3072, 4096]) {
  const kp = await genRsa("RSA-OAEP", bits);
  const wrapped = new Uint8Array(await subtle.encrypt({ name: "RSA-OAEP", label }, kp.publicKey, aesKey));
  const enc = await time(scale(300), () => subtle.encrypt({ name: "RSA-OAEP", label }, kp.publicKey, aesKey));
  const dec = await time(scale(100), () => subtle.decrypt({ name: "RSA-OAEP", label }, kp.privateKey, wrapped));
  est.push([`RSA-OAEP-${bits} (key transport)`, ms(enc), ms(dec), wrapped.length]);
}
{
  // ECDH(E): ephemeral X25519 + HKDF on the sender's side, X25519 + HKDF on the receiver's
  const recipient = await genX();
  const hkdf = async (shared: ArrayBuffer) =>
    subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: label }, await subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]), 256);
  const eph = await genX();
  const send = await time(scale(500), async () => {
    const e = await genX();
    await hkdf(await subtle.deriveBits({ name: "X25519", public: recipient.publicKey }, e.privateKey, 256));
  });
  const recv = await time(scale(500), async () => hkdf(await subtle.deriveBits({ name: "X25519", public: eph.publicKey }, recipient.privateKey, 256)));
  est.push(["X25519 ECDHE + HKDF (key agreement)", ms(send), ms(recv), 32]);
}
table(["Method", "Sender (ms)", "Receiver (ms)", "Bytes sent"], est);

// ---------- signatures ----------

console.log("## Signing a 1 KiB packet\n");
const msg = randomBytes(1024);
const sigRows: (string | number)[][] = [];
for (const bits of [2048, 3072, 4096]) {
  const kp = await genRsa("RSA-PSS", bits);
  const p = { name: "RSA-PSS", saltLength: 32 };
  const sig = await subtle.sign(p, kp.privateKey, msg);
  sigRows.push([`RSA-PSS-${bits}`, ms(await time(scale(100), () => subtle.sign(p, kp.privateKey, msg))), ms(await time(scale(300), () => subtle.verify(p, kp.publicKey, sig, msg))), sig.byteLength]);
}
{
  const kp = await genEd();
  const sig = await subtle.sign("Ed25519", kp.privateKey, msg);
  sigRows.push(["Ed25519", ms(await time(scale(500), () => subtle.sign("Ed25519", kp.privateKey, msg))), ms(await time(scale(500), () => subtle.verify("Ed25519", kp.publicKey, sig, msg))), sig.byteLength]);
}
table(["Algorithm", "Sign (ms)", "Verify (ms)", "Signature (bytes)"], sigRows);

// ---------- AES-GCM ----------

console.log("## AES-256-GCM (content encryption)\n");
const aes = await subtle.importKey("raw", randomBytes(32), "AES-GCM", false, ["encrypt"]);
const gcmRows: (string | number)[][] = [];
for (const [name, size, n] of [["100 B", 100, 2000], ["1 KiB", 1024, 2000], ["64 KiB", 65536, 300], ["1 MiB", 1 << 20, 40], ["16 MiB", 16 << 20, 5]] as const) {
  const data = randomBytes(size);
  const t = await time(scale(n), () => subtle.encrypt({ name: "AES-GCM", iv: randomBytes(12) }, aes, data));
  gcmRows.push([name, ms(t), size >= 65536 ? `${((size / (1 << 20)) / (t / 1000)).toFixed(0)} MiB/s` : "-"]);
}
table(["Message", "Encrypt (ms)", "Throughput"], gcmRows);

// ---------- full packets ----------

console.log("## Full RSA packet (lib/e2ee/rsa.ts, RSA-3072)\n");
const [alice, bob] = await Promise.all([generateRsaIdentity("alice"), generateRsaIdentity("bob")]);
const dir = new Map([[alice.pub.userId, alice.pub]]);
const text = "x".repeat(100);
const pktRows: (string | number)[][] = [];
{
  // first packet of a session: OAEP + GCM + PSS on the way out, PSS + OAEP + GCM on the way in
  const sendFirst = await time(scale(50), async () => {
    const s = new RsaSender(alice);
    await s.send(bob.pub, text);
  });
  // each receive needs its own first packet (a second one would be a replay)
  const firsts = await Promise.all(Array.from({ length: scale(50) }, () => new RsaSender(alice).send(bob.pub, text)));
  let i = 0;
  const recvOnly = await time(scale(50) - 1, () => new RsaReceiver(bob, (u) => dir.get(u)).receive(firsts[i++ % firsts.length]));

  const s = new RsaSender(alice, { maxMessages: 1e9, maxAgeMs: 1e12 });
  const r = new RsaReceiver(bob, (u) => dir.get(u));
  const first = await s.send(bob.pub, text);
  await r.receive(first);
  const nexts: Awaited<ReturnType<typeof s.send>>[] = [];
  const sendNext = await time(scale(100), async () => nexts.push(await s.send(bob.pub, text)));
  let j = 0;
  const recvNext = await time(nexts.length - 1, () => r.receive(nexts[j++]));
  pktRows.push(["First of a session (with wrapped key)", ms(sendFirst), ms(recvOnly), packetSize(first)]);
  pktRows.push(["Next ones (session key reused)", ms(sendNext), ms(recvNext), packetSize(nexts[0])]);
}
table(["100-byte message", "Send (ms)", "Receive (ms)", "Packet (bytes, JSON)"], pktRows);

// ---------- sizes ----------

console.log("## Cryptographic overhead per message (raw bytes, before base64/JSON)\n");
const overhead = (wrap: number, sig: number) => wrap + sig + 16; // + GCM tag (nonce derived, not sent)
table(
  ["Scheme", "Key material", "Signature", "GCM tag", "Total"],
  [
    ["RSA-3072: OAEP + PSS (first packet)", 384, 384, 16, overhead(384, 384)],
    ["RSA-3072: PSS only (next packets)", 0, 384, 16, overhead(0, 384)],
    ["RSA-2048: OAEP + PSS (first packet)", 256, 256, 16, overhead(256, 256)],
    ["X25519 ephemeral + Ed25519", 32, 64, 16, overhead(32, 64)],
  ]
);

const pub = (k: { n: string }) => Math.ceil((k.n.length * 6) / 8);
console.log(`Public keys: RSA-3072 = ${pub(alice.pub.enc)} bytes of modulus (×2 for OAEP + PSS), X25519 / Ed25519 = 32 bytes each.\n`);
