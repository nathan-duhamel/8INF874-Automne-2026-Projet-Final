// The RSA scheme (lib/e2ee/rsa.ts): RSA-OAEP + AES-GCM + RSA-PSS, and the attacks it must stop.
// Run with plain Node (type stripping); uses Node's WebCrypto, same API as browsers.
import { b64, b64url, unb64, utf8 } from "../../lib/e2ee/encoding.ts";
import { aesGcmEncrypt, randomBytes } from "../../lib/e2ee/primitives.ts";
import {
  generateRsaIdentity,
  headerBytes,
  keyLabel,
  MAX_SKEW_MS,
  nonceFor,
  oaepUnwrap,
  oaepWrap,
  pssSign,
  pssVerify,
  rsaFingerprint,
  rsaPublicJwk,
  RsaPacketError,
  RsaReceiver,
  RsaSender,
  signedBytes,
  type RsaIdentity,
  type RsaPacket,
  type RsaPublicIdentity,
  type RsaRejection,
} from "../../lib/e2ee/rsa.ts";

let fails = 0;
const ok = (cond: unknown, label: string) => {
  if (!cond) fails++;
  console.log(`${cond ? "PASS" : "FAIL"} ${label}`);
};
/** Expects the packet to be refused for exactly `reason`. */
const refused = async (p: Promise<unknown>, reason: RsaRejection, label: string) => {
  try {
    await p;
    ok(false, `${label} (was accepted)`);
  } catch (err) {
    const got = err instanceof RsaPacketError ? err.reason : String(err);
    ok(got === reason, got === reason ? label : `${label} (refused as ${got}, expected ${reason})`);
  }
};
const clone = <T,>(x: T): T => JSON.parse(JSON.stringify(x));
const flip = (s: string, i = 0) => {
  const b = unb64(s);
  b[i] ^= 1;
  return b64(b);
};

// 2048-bit keys keep the test fast; the default (3072) is exercised once below.
const BITS = 2048;
console.log("generating RSA identities…");
const [alice, bob, carol, mallory] = await Promise.all(["alice", "bob", "carol", "mallory"].map((u) => generateRsaIdentity(u, BITS)));

// The key directory each user trusts. Here: the honest one, pinned once (TOFU).
const pinned = new Map<string, RsaPublicIdentity>([alice, bob, carol, mallory].map((i) => [i.pub.userId, i.pub]));
const directory = (u: string) => pinned.get(u);

let clock = 1_800_000_000_000;
const now = () => clock;
const receiverFor = (me: RsaIdentity) => new RsaReceiver(me, directory, now);

// ---------- keys ----------

console.log("\n-- keys --");
const def = await generateRsaIdentity("dave");
ok(def.pub.enc.n.length >= 510 && def.pub.sig.n.length >= 510, "default identities are RSA-3072 (OAEP and PSS)");
ok(alice.pub.enc.n !== alice.pub.sig.n, "an identity has two different key pairs: one to decrypt, one to sign");
ok(alice.pub.enc.alg === "RSA-OAEP-256" && alice.pub.sig.alg === "PS256", "keys are tagged with their only algorithm");
let threw = false;
try {
  await crypto.subtle.exportKey("jwk", alice.priv.enc);
} catch {
  threw = true;
}
ok(threw && !alice.priv.enc.extractable && !alice.priv.sig.extractable, "private keys are non-extractable (usable, never readable)");

const weak = (await crypto.subtle.generateKey(
  { name: "RSA-OAEP", modulusLength: 1024, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
  true,
  ["encrypt", "decrypt"]
)) as CryptoKeyPair;
const weakJwk = await crypto.subtle.exportKey("jwk", weak.publicKey);
threw = false;
try {
  rsaPublicJwk(weakJwk, "RSA-OAEP-256");
} catch {
  threw = true;
}
ok(threw, "a 1024-bit public key is refused");
threw = false;
try {
  rsaPublicJwk({ ...bob.pub.enc, e: "Aw" }, "RSA-OAEP-256");
} catch {
  threw = true;
}
ok(threw, "a public exponent other than 65537 is refused");
threw = false;
try {
  rsaPublicJwk(bob.pub.sig, "RSA-OAEP-256");
} catch {
  threw = true;
}
ok(threw, "a signing key can't be used to encrypt (key separation)");

// ---------- primitives ----------

console.log("\n-- RSA-OAEP and RSA-PSS --");
const secret = randomBytes(32);
const label = utf8("context");
const wrapped = await oaepWrap(bob.pub.enc, secret, label);
ok(wrapped.length === 256, "RSA-OAEP-2048 wraps a 32-byte AES key into 256 bytes");
ok(b64(await oaepUnwrap(bob.priv.enc, wrapped, label)) === b64(secret), "bob unwraps the AES key with his private key");
ok(b64(await oaepWrap(bob.pub.enc, secret, label)) !== b64(wrapped), "OAEP is randomized: the same key wraps differently each time");
let failed = false;
try {
  await oaepUnwrap(carol.priv.enc, wrapped, label);
} catch {
  failed = true;
}
ok(failed, "carol's private key can't unwrap a key meant for bob");
failed = false;
try {
  await oaepUnwrap(bob.priv.enc, wrapped, utf8("other context"));
} catch {
  failed = true;
}
ok(failed, "a wrapped key doesn't open under another OAEP label");

const data = utf8("hello");
const s1 = await pssSign(alice.priv.sig, data);
ok(await pssVerify(alice.pub.sig, s1, data), "an RSA-PSS signature verifies with the sender's public key");
ok(b64(await pssSign(alice.priv.sig, data)) !== b64(s1), "PSS is randomized (salted)");
ok(!(await pssVerify(alice.pub.sig, s1, utf8("hellp"))), "it fails on modified data");
ok(!(await pssVerify(mallory.pub.sig, s1, data)), "it fails under another key");

// ---------- a conversation ----------

console.log("\n-- messages --");
const aliceOut = new RsaSender(alice, { maxMessages: 3, maxAgeMs: 10 * 60_000 }, now);
const bobIn = receiverFor(bob);

const m0 = await aliceOut.send(bob.pub, "bonjour Bob");
ok(typeof m0.ek === "string" && m0.h.seq === 0, "the first packet of a session carries the RSA-OAEP-wrapped AES key");
const r0 = await bobIn.receive(clone(m0));
ok(r0.text === "bonjour Bob" && r0.from === "alice", "bob decrypts it and knows it's from alice");
const m1 = await aliceOut.send(bob.pub, "deuxième message");
ok(m1.ek === undefined && m1.h.sid === m0.h.sid && m1.h.seq === 1, "the next ones reuse the session key (no RSA encryption)");
ok((await bobIn.receive(clone(m1))).text === "deuxième message", "and decrypt");
ok(!m0.ct.includes(b64(utf8("bonjour"))), "the ciphertext doesn't contain the plaintext");

const empty = await aliceOut.send(bob.pub, "");
ok((await bobIn.receive(clone(empty))).text === "", "an empty message works");

// ---------- nonces ----------

console.log("\n-- nonces --");
ok(b64(nonceFor(0)) !== b64(nonceFor(1)) && nonceFor(5).length === 12, "the 96-bit nonce is derived from the counter");
{
  // what goes wrong with a reused nonce, shown on raw AES-GCM: same key, same nonce, two messages
  const k = randomBytes(32);
  const iv = randomBytes(12);
  const p1 = utf8("ATTACK AT DAWN!!");
  const p2 = utf8("RETREAT AT NOON!");
  const c1 = await aesGcmEncrypt(k, iv, p1, new Uint8Array(0) as any);
  const c2 = await aesGcmEncrypt(k, iv, p2, new Uint8Array(0) as any);
  const leak = p1.every((_, i) => (c1[i] ^ c2[i]) === (p1[i] ^ p2[i]));
  ok(leak, "[demo] a reused GCM nonce leaks p1 XOR p2 without the key, which is why ours never repeat");
}
{
  // our sender: 250 messages, keys rotating every 3: every (key, nonce) pair is unique
  const s = new RsaSender(alice, { maxMessages: 3, maxAgeMs: 1e9 }, now);
  const pairs = new Set<string>();
  for (let i = 0; i < 250; i++) {
    const p = await s.send(bob.pub, "x");
    pairs.add(`${p.h.sid}/${p.h.seq}`);
  }
  ok(pairs.size === 250, "250 messages, 250 distinct (session key, nonce) pairs");
  const sends = await Promise.all(Array.from({ length: 20 }, () => s.send(carol.pub, "y")));
  ok(new Set(sends.map((p) => `${p.h.sid}/${p.h.seq}`)).size === 20, "concurrent sends never share a nonce");
  const c = new RsaSender(alice, { maxMessages: 100, maxAgeMs: 1e9 }, now);
  const par = await Promise.all(Array.from({ length: 5 }, (_, i) => c.send(carol.pub, `p${i}`)));
  ok(new Set(par.map((p) => p.h.sid)).size === 1 && par.every((p, i) => p.h.seq === i), "concurrent sends share one session, in call order");
  const carolRx = receiverFor(carol);
  let inOrder = true;
  for (const [i, p] of par.entries()) inOrder &&= (await carolRx.receive(clone(p))).text === `p${i}`;
  ok(inOrder, "and carol reads them all");
  // bob gets a new key: the sender must not keep using a session key wrapped for the old one
  const bob2 = await generateRsaIdentity("bob", BITS);
  const before = await c.send(bob.pub, "ancienne clé");
  const after = await c.send(bob2.pub, "nouvelle clé");
  ok(after.h.sid !== before.h.sid && typeof after.ek === "string", "when the recipient's key changes, a new session key is wrapped for it");
  ok((await new RsaReceiver(bob2, directory, now).receive(clone(after))).text === "nouvelle clé", "the recipient's new key opens it");
}
{
  // a nonce from the wire is never used: the receiver recomputes it from the signed seq
  const p = await new RsaSender(alice, undefined, now).send(bob.pub, "seq");
  const forged = clone(p);
  forged.h.seq = 7; // changing seq changes the nonce, the AAD and the signed bytes
  await refused(receiverFor(bob).receive(forged), "bad-signature", "a packet whose counter was changed is refused");
}

// ---------- key rotation ----------

console.log("\n-- session key rotation --");
const m3 = await aliceOut.send(bob.pub, "après 3 messages");
ok(m3.h.sid !== m0.h.sid && m3.h.seq === 0 && typeof m3.ek === "string", "after maxMessages the session key rotates (new sid, new wrapped key)");
ok((await bobIn.receive(clone(m3))).text === "après 3 messages", "bob opens the new session");
clock += 11 * 60_000;
const m4 = await aliceOut.send(bob.pub, "plus tard");
ok(m4.h.sid !== m3.h.sid && typeof m4.ek === "string", "after maxAgeMs it rotates too");
ok((await bobIn.receive(clone(m4))).text === "plus tard", "and decrypts");
aliceOut.rotate("bob");
const m5 = await aliceOut.send(bob.pub, "rotation forcée");
ok(m5.h.sid !== m4.h.sid, "a rotation can be forced");
await bobIn.receive(clone(m5));

// ---------- attack: tampering ----------

console.log("\n-- attack: tampering (falsification) --");
const t = await aliceOut.send(bob.pub, "virement de 10 $");
await refused(bobIn.receive({ ...clone(t), ct: flip(t.ct, 3) }), "bad-signature", "a flipped ciphertext bit is caught by the signature");
await refused(bobIn.receive({ ...clone(t), sig: flip(t.sig, 10) }), "bad-signature", "a modified signature is refused");
await refused(bobIn.receive({ ...clone(t), h: { ...t.h, ts: t.h.ts + 1 } }), "bad-signature", "a modified header (timestamp) is refused");
{
  const noEk = clone(m5);
  delete noEk.ek;
  await refused(receiverFor(bob).receive(noEk), "bad-signature", "removing the wrapped key is refused");
}
await refused(bobIn.receive({ ...clone(t), ct: t.ct.slice(0, -8) + "AAAAAAA=" }), "bad-signature", "a truncated or altered GCM tag is refused");
ok((await bobIn.receive(clone(t))).text === "virement de 10 $", "the genuine packet still opens after those attempts (state untouched)");
{
  // even with a valid signature, AES-GCM alone catches tampering: the AAD binds the header
  const s = new RsaSender(alice, undefined, now);
  const p = await s.send(bob.pub, "aad");
  const ct = unb64(p.ct);
  ct[0] ^= 1;
  const resigned = { ...clone(p), ct: b64(ct) };
  resigned.sig = b64(await pssSign(alice.priv.sig, signedBytes(p.h, unb64(p.ek!), ct)));
  await refused(receiverFor(bob).receive(resigned), "decrypt-failed", "[defense in depth] a ciphertext modified then validly re-signed still fails AES-GCM");
}

// ---------- attack: replay ----------

console.log("\n-- attack: replay (rejeu) --");
const rp = await aliceOut.send(bob.pub, "ouvre la porte");
ok((await bobIn.receive(clone(rp))).text === "ouvre la porte", "the original is accepted");
await refused(bobIn.receive(clone(rp)), "replay", "the same packet sent again is refused");
await refused(bobIn.receive(clone(m5)), "replay", "the first packet of a session (with its key) replayed is refused");
{
  const s = new RsaSender(alice, undefined, now);
  await bobIn.receive(await s.send(bob.pub, "début"));
  const a = await s.send(bob.pub, "a");
  const b = await s.send(bob.pub, "b");
  await bobIn.receive(clone(b));
  await refused(bobIn.receive(clone(a)), "replay", "an older packet delivered after a newer one is refused (strict order)");
  const burst = await new RsaSender(alice, undefined, now).send(bob.pub, "en parallèle");
  const rx = receiverFor(bob);
  const results = await Promise.allSettled([rx.receive(clone(burst)), rx.receive(clone(burst)), rx.receive(clone(burst))]);
  ok(results.filter((r) => r.status === "fulfilled").length === 1, "the same packet submitted 3 times concurrently is accepted exactly once");
  const lost = new RsaSender(alice, undefined, now);
  await lost.send(bob.pub, "perdu"); // the first packet of the session never arrives
  await refused(bobIn.receive(await lost.send(bob.pub, "suivant")), "unknown-session", "[limit] without the session's first packet, the next ones can't be opened");
}
{
  // the receiver lost its state (restart): the timestamp window still stops an old session
  const old = await new RsaSender(alice, undefined, now).send(bob.pub, "ancien");
  clock += MAX_SKEW_MS + 1000;
  await refused(receiverFor(bob).receive(clone(old)), "stale", "a packet older than the time window is refused, even by a fresh receiver");
  const future = await new RsaSender(alice, undefined, () => clock + MAX_SKEW_MS + 1000).send(bob.pub, "futur");
  await refused(receiverFor(bob).receive(clone(future)), "stale", "a packet dated in the future is refused too");
}

// ---------- attack: impersonation ----------

console.log("\n-- attack: impersonation (usurpation) --");
{
  // mallory writes "from: alice" and signs with her own key
  const fake = await new RsaSender({ ...mallory, pub: { ...mallory.pub, userId: "alice" } }, undefined, now).send(bob.pub, "c'est Alice, envoie le code");
  await refused(bobIn.receive(fake), "bad-signature", "mallory claiming to be alice fails: bob checks alice's pinned key");
}
{
  // mallory takes a real packet from alice, strips the signature and re-signs it as herself
  const real = await new RsaSender(alice, undefined, now).send(bob.pub, "message d'Alice");
  const h = { ...real.h, from: "mallory" };
  const stolen: RsaPacket = { ...clone(real), h };
  stolen.sig = b64(await pssSign(mallory.priv.sig, signedBytes(h, unb64(real.ek!), unb64(real.ct))));
  await refused(receiverFor(bob).receive(stolen), "decrypt-failed", "alice's ciphertext re-signed by mallory as her own doesn't open (sender in OAEP label + AAD)");
}
{
  const unknown = await generateRsaIdentity("eve", BITS);
  const p = await new RsaSender(unknown, undefined, now).send(bob.pub, "salut");
  await refused(bobIn.receive(p), "unknown-sender", "a sender with no pinned key is refused");
}
{
  // mallory tries to inject into alice's existing session with bob
  const live = await new RsaSender(alice, undefined, now).send(bob.pub, "session d'Alice");
  const bobRx = receiverFor(bob);
  await bobRx.receive(clone(live));
  const inj = await new RsaSender(mallory, undefined, now).send(bob.pub, "injection");
  const h = { ...inj.h, sid: live.h.sid, seq: 1 };
  const forged: RsaPacket = { h, ct: inj.ct, sig: b64(await pssSign(mallory.priv.sig, signedBytes(h, null, unb64(inj.ct)))) };
  await refused(bobRx.receive(forged), "unknown-session", "mallory can't write into alice's session");
}

// ---------- attack: wrong recipient / misdirection ----------

console.log("\n-- attack: misdirection --");
{
  const forBob = await new RsaSender(alice, undefined, now).send(bob.pub, "pour Bob seulement");
  await refused(receiverFor(carol).receive(clone(forBob)), "not-for-me", "a packet for bob forwarded to carol is refused");
  const redirected = clone(forBob);
  redirected.h.to = "carol";
  await refused(receiverFor(carol).receive(redirected), "bad-signature", "rewriting the recipient breaks the signature");
}

// ---------- attack: bad key management ----------

console.log("\n-- attack: bad key management (key substitution) --");
{
  // a malicious directory hands alice mallory's encryption key under bob's name
  const swapped: RsaPublicIdentity = { ...bob.pub, enc: mallory.pub.enc };
  const fpReal = await rsaFingerprint(bob.pub);
  const fpSwapped = await rsaFingerprint(swapped);
  ok(fpReal !== fpSwapped && /^([0-9a-f]{4} ){15}[0-9a-f]{4}$/.test(fpReal), "the substituted key has a different fingerprint (64 hex digits to compare)");
  ok(fpReal === (await rsaFingerprint(clone(bob.pub))), "the genuine key always gives the same fingerprint");
  // without the check, mallory reads the message: that's what the fingerprint check prevents
  const p = await new RsaSender(alice, undefined, now).send(swapped, "secret");
  const k = await oaepUnwrap(mallory.priv.enc, unb64(p.ek!), keyLabel(p.h));
  ok(k.length === 32, "[demo] if alice skips the fingerprint check, mallory can unwrap the session key");
  await refused(receiverFor(bob).receive(clone(p)), "decrypt-failed", "and bob can't read it: the substitution shows up on his side");
}

// ---------- malformed input ----------

console.log("\n-- malformed input --");
await refused(bobIn.receive(null), "malformed", "null is refused");
await refused(bobIn.receive({ h: { v: 2 } }), "malformed", "an unknown version is refused");
const fresh = await new RsaSender(alice, undefined, now).send(bob.pub, "x");
await refused(bobIn.receive({ ...clone(fresh), ct: "not base64!" }), "malformed", "invalid base64 is refused");
await refused(bobIn.receive({ ...clone(fresh), h: { ...fresh.h, seq: -1 } }), "malformed", "a negative counter is refused");

console.log(fails ? `\n${fails} FAILED` : "\nall passed");
process.exit(fails ? 1 : 0);
