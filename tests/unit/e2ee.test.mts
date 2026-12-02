// The end-to-end encryption core: X3DH, the Double Ratchet, sessions between
// devices, message content, the archive and the password-wrapped master key.
// Run with plain Node (type stripping); uses Node's WebCrypto, same API as browsers.
import { fromUtf8, utf8, unb64, b64 } from "../../lib/e2ee/encoding.ts";
import { generateIdentity, checkSignedPreKey, type Identity } from "../../lib/e2ee/x3dh.ts";
import { MAX_SKIP } from "../../lib/e2ee/ratchet.ts";
import {
  addPreKeys,
  decryptFromDevice,
  encryptToDevice,
  newDevice,
  rotateSignedPreKey,
  consumePreKey,
  type DeviceSecrets,
  type SessionRecord,
} from "../../lib/e2ee/sessions.ts";
import {
  checkPayload,
  dmConversation,
  envelopeContent,
  keyFromEnvelope,
  openAccountCopy,
  openFile,
  openJson,
  openPayload,
  sealFile,
  sealForAccount,
  sealJson,
  sealPayload,
  unwrapFromArchive,
  wrapForArchive,
  deriveSubkey,
} from "../../lib/e2ee/content.ts";
import { unwrapMasterKey, wrapMasterKey, WrongPasswordError } from "../../lib/e2ee/backup.ts";
import { identityFingerprint, safetyNumber } from "../../lib/e2ee/safety.ts";
import { randomBytes } from "../../lib/e2ee/primitives.ts";

let fails = 0;
const ok = (cond: unknown, label: string) => {
  if (!cond) fails++;
  console.log(`${cond ? "PASS" : "FAIL"} ${label}`);
};
const rejects = async (p: Promise<unknown>, label: string) => {
  try {
    await p;
    ok(false, label);
  } catch {
    ok(true, label);
  }
};

// ---------- a tiny in-memory "server" of devices ----------

type Dev = {
  userId: string;
  deviceId: string;
  identity: Identity;
  secrets: DeviceSecrets;
  bundle: { spk: Awaited<ReturnType<typeof newDevice>>["spk"]; opks: { id: number; key: any }[] };
  sessions: Map<string, SessionRecord>;
};

async function makeDevice(userId: string, deviceId: string, identity?: Identity): Promise<Dev> {
  identity ??= await generateIdentity();
  const { secrets, spk, preKeys } = await newDevice(identity, userId, deviceId, 3);
  return { userId, deviceId, identity, secrets, bundle: { spk, opks: preKeys }, sessions: new Map() };
}

const addr = (d: Dev) => `${d.userId}/${d.deviceId}`;
const AD = utf8("test-extra-ad");

async function send(from: Dev, to: Dev, text: string, opts: { noOpk?: boolean } = {}) {
  const { record, envelope } = await encryptToDevice(
    from.sessions.get(addr(to)) ?? null,
    from,
    to,
    utf8(text),
    AD,
    async () => ({
      identity: to.identity.pub,
      bundle: { deviceId: to.deviceId, spk: to.bundle.spk, opk: opts.noOpk ? null : to.bundle.opks.shift() ?? null },
    })
  );
  from.sessions.set(addr(to), record);
  return envelope;
}

/** `directory` is the identity the key server publishes for the sender's account. */
async function receive(to: Dev, from: Dev, envelope: { header: unknown; body: string }, extra = AD, directory = from.identity) {
  const r = await decryptFromDevice(to.sessions.get(addr(from)) ?? null, to, from, envelope, extra, async (ik) => {
    if ((await identityFingerprint(ik)) !== (await identityFingerprint(directory.pub))) throw new Error("untrusted identity");
  });
  to.sessions.set(addr(from), r.record);
  consumePreKey(to.secrets, r.usedOneTimePreKey);
  return fromUtf8(r.plaintext);
}

// ---------- X3DH + first messages ----------

const alice = await makeDevice("ALICE", "a1");
const bob = await makeDevice("BOB", "b1");

const opkCount = Object.keys(bob.secrets.opks).length;
const e1 = await send(alice, bob, "hello bob");
ok(!!(e1.header as any).x3dh, "first message carries the X3DH header");
ok((await receive(bob, alice, e1)) === "hello bob", "bob runs X3DH and decrypts the first message");
ok(Object.keys(bob.secrets.opks).length === opkCount - 1, "the one-time prekey is deleted after use");

const e2 = await send(alice, bob, "second, before any reply");
ok(!!(e2.header as any).x3dh, "X3DH header repeats until bob answers");
ok((await receive(bob, alice, e2)) === "second, before any reply", "repeated prekey message reuses the session (no second X3DH)");

const r1 = await send(bob, alice, "hi alice");
ok((await receive(alice, bob, r1)) === "hi alice", "bob replies (DH ratchet step)");
const e3 = await send(alice, bob, "after reply");
ok(!(e3.header as any).x3dh, "once answered, no more X3DH header");
ok((await receive(bob, alice, e3)) === "after reply", "conversation continues");

// ---------- ratchet properties ----------

await receive(alice, bob, await send(bob, alice, "ack"));
let lastDh = (e3.header as any).dh;
let dhChanges = 0;
for (let i = 0; i < 6; i++) {
  const a = await send(alice, bob, `a${i}`);
  await receive(bob, alice, a);
  const b = await send(bob, alice, `b${i}`);
  await receive(alice, bob, b);
  if ((a.header as any).dh !== lastDh) dhChanges++;
  lastDh = (a.header as any).dh;
}
ok(dhChanges === 6, "every change of direction uses a new ratchet key (post-compromise security)");

const burst = [];
for (let i = 0; i < 5; i++) burst.push(await send(alice, bob, `m${i}`));
const order = [3, 0, 4, 1, 2];
const got = [];
for (const i of order) got.push(await receive(bob, alice, burst[i]));
ok(got.join(",") === "m3,m0,m4,m1,m2", "out-of-order messages decrypt (skipped keys)");
ok(bob.sessions.get(addr(alice))!.active!.skipped.length === 0, "skipped keys are deleted once used");

await rejects(receive(bob, alice, burst[2]), "a replayed message is rejected");
await rejects(receive(bob, alice, burst[4]), "a replay of the newest message is rejected");

const tampered = await send(alice, bob, "tamper me");
const before = JSON.stringify(bob.sessions.get(addr(alice)));
const flipped = unb64(tampered.body);
flipped[3] ^= 1;
await rejects(receive(bob, alice, { header: tampered.header, body: b64(flipped) }), "a modified ciphertext is rejected");
await rejects(receive(bob, alice, { header: { ...(tampered.header as any), n: (tampered.header as any).n + 1 }, body: tampered.body }), "a modified header is rejected");
await rejects(receive(bob, alice, tampered, utf8("other message")), "an envelope moved to another message (other AD) is rejected");
ok(JSON.stringify(bob.sessions.get(addr(alice))) === before, "failed decryptions leave the session untouched");
ok((await receive(bob, alice, tampered)) === "tamper me", "the genuine message still decrypts afterwards");

// forward secrecy: an old copy of bob's state can't decrypt what came before it
const snapshot = structuredClone(bob.sessions.get(addr(alice))!);
const fsMsg = await send(alice, bob, "fs");
await receive(bob, alice, fsMsg);
const stolen = await makeDevice("BOB", "b1", bob.identity);
stolen.secrets = bob.secrets;
stolen.sessions.set(addr(alice), structuredClone(bob.sessions.get(addr(alice))!));
await rejects(receive(stolen, alice, fsMsg), "state captured after reading a message can't decrypt it again (forward secrecy)");
void snapshot;

const gap = [];
for (let i = 0; i <= MAX_SKIP + 1; i++) gap.push(await send(alice, bob, "x"));
await rejects(receive(bob, alice, gap.at(-1)!), "too many skipped messages is refused (bounded memory)");

// ---------- identity and prekeys ----------

const mallory = await makeDevice("MALLORY", "m1");
const carol = await makeDevice("CAROL", "c1");
const forged = { ...carol.bundle.spk, key: mallory.bundle.spk.key };
await rejects(checkSignedPreKey(carol.identity.pub, "CAROL", "c1", forged), "a swapped signed prekey fails its signature");
await rejects(checkSignedPreKey(carol.identity.pub, "CAROL", "c2", carol.bundle.spk), "a signed prekey is bound to its device");
await rejects(
  encryptToDevice(null, alice, carol, utf8("x"), AD, async () => ({ identity: mallory.identity.pub, bundle: { deviceId: "c1", spk: carol.bundle.spk } })),
  "a bundle whose prekey isn't signed by the identity is refused"
);

// impersonation: mallory claims to be alice, bob checks the identity against the directory
const fake = await makeDevice("ALICE", "a2", mallory.identity);
const fakeEnv = await send(fake, bob, "it's alice, honest");
await rejects(receive(bob, fake, fakeEnv, AD, alice.identity), "a prekey message from an identity that isn't the sender's is refused");

// no one-time prekey left: X3DH still works with 3 DHs
const dave = await makeDevice("DAVE", "d1");
const nd = await send(alice, dave, "no opk", { noOpk: true });
ok((await receive(dave, alice, nd)) === "no opk", "X3DH without a one-time prekey works");

// signed prekey rotation: messages prepared against the old one still open
const erin = await makeDevice("ERIN", "e1");
const early = await send(alice, erin, "sent before rotation");
erin.bundle.spk = await rotateSignedPreKey(erin.secrets, erin.identity);
ok((await receive(erin, alice, early)) === "sent before rotation", "a retired signed prekey still opens in-flight messages");
ok((await addPreKeys(erin.secrets, 2)).length === 2, "more one-time prekeys can be added");

// ---------- several devices, simultaneous starts ----------

const bob2 = await makeDevice("BOB", "b2", bob.identity);
const toB2 = await send(alice, bob2, "hi second device");
ok((await receive(bob2, alice, toB2)) === "hi second device", "a second device of the same account has its own session");

const f1 = await makeDevice("FRANK", "f1");
const g1 = await makeDevice("GRACE", "g1");
const fromF = await send(f1, g1, "f first");
const fromG = await send(g1, f1, "g first");
ok((await receive(g1, f1, fromF)) === "f first" && (await receive(f1, g1, fromG)) === "g first", "both sides start a session at once");
const f2 = await send(f1, g1, "f again");
ok((await receive(g1, f1, f2)) === "f again", "messages still flow after simultaneous starts");
const g2 = await send(g1, f1, "g again");
ok((await receive(f1, g1, g2)) === "g again", "...in both directions");
const f3 = await send(f1, g1, "converged");
ok((await receive(g1, f1, f3)) === "converged", "sessions converge");

// ---------- message content, envelopes, archive ----------

const ctx = { conversation: dmConversation("ALICE", "BOB"), senderId: "ALICE", clientId: "cid-1" };
const payload = { v: 1 as const, text: "hello with a file" };
const sealed = await sealPayload(payload, ctx);
const inner = envelopeContent(sealed.key, sealed.hash, ctx);
const k = await keyFromEnvelope(inner, sealed.ciphertext, ctx);
ok((await openPayload(k, sealed.iv, sealed.ciphertext, ctx)).text === "hello with a file", "content key opens the shared ciphertext");
const other = await sealPayload({ v: 1, text: "evil" }, ctx);
await rejects(keyFromEnvelope(inner, other.ciphertext, ctx), "an envelope doesn't accept a different ciphertext");
await rejects(keyFromEnvelope(inner, sealed.ciphertext, { ...ctx, clientId: "cid-2" }), "an envelope doesn't accept another message ID");
await rejects(openPayload(k, sealed.iv, sealed.ciphertext, { ...ctx, senderId: "MALLORY" }), "content is bound to its sender");

// account copies: for recipient devices that didn't exist when the message was sent
const copy = await sealForAccount(k, sealed.hash, ctx, alice.identity.priv, "BOB", bob.identity.pub);
const bobAccount = { userId: "BOB", identity: bob.identity };
ok(b64(await openAccountCopy(copy, sealed.ciphertext, ctx, bobAccount, alice.identity.pub)) === b64(k), "any device of the recipient's account opens the account copy");
await rejects(openAccountCopy(copy, sealed.ciphertext, ctx, bobAccount, mallory.identity.pub), "an account copy must be signed by the sender's identity");
await rejects(openAccountCopy(copy, other.ciphertext, ctx, bobAccount, alice.identity.pub), "an account copy is bound to its ciphertext");
await rejects(openAccountCopy(copy, sealed.ciphertext, { ...ctx, clientId: "cid-2" }, bobAccount, alice.identity.pub), "...and to its message ID");
await rejects(openAccountCopy(copy, sealed.ciphertext, ctx, { userId: "CAROL", identity: carol.identity }, alice.identity.pub), "only the addressed account can open it");
const mauled = unb64(copy);
mauled[40] ^= 1;
await rejects(openAccountCopy(b64(mauled), sealed.ciphertext, ctx, bobAccount, alice.identity.pub), "a modified account copy is rejected");

const master = randomBytes(32);
const archiveKey = await deriveSubkey(master, "archive");
const wrapped = await wrapForArchive(archiveKey, k, ctx);
const back = await unwrapFromArchive(archiveKey, wrapped, ctx);
ok(b64(back) === b64(k), "archive wraps and unwraps a content key");
await rejects(unwrapFromArchive(archiveKey, wrapped, { ...ctx, clientId: "x" }), "archive entries are bound to their message");
await rejects(unwrapFromArchive(await deriveSubkey(randomBytes(32), "archive"), wrapped, ctx), "another account's archive key can't unwrap");

const doc = await sealJson(await deriveSubkey(master, "keyring"), "keyring:ALICE", { BOB: "pinned" });
ok((await openJson<any>(await deriveSubkey(master, "keyring"), "keyring:ALICE", doc)).BOB === "pinned", "sealed JSON round trip");
await rejects(openJson(await deriveSubkey(master, "keyring"), "keyring:BOB", doc), "sealed JSON is bound to its label");

ok(checkPayload({ v: 1, attachments: [{ id: "x".repeat(24), kind: "image", mime: "text/html", name: "a/b", key: b64(randomBytes(32)), sha256: b64(randomBytes(32)), size: 3 }] }).attachments![0].kind === "file", "an 'image' that's really HTML is shown as a plain file");
ok(checkPayload({ v: 1, text: "x".repeat(5000) }).text!.length === 2000, "text is capped");

const file = randomBytes(100_000);
const sf = await sealFile(file);
ok(b64(await openFile(sf.blob, sf.key, sf.sha256)) === b64(file), "file encrypt/decrypt");
const badBlob = sf.blob.slice();
badBlob[50] ^= 1;
await rejects(openFile(badBlob, sf.key, sf.sha256), "a modified file is rejected");

// ---------- master key backup ----------

const fast = { m: 19456, t: 1, p: 1 };
const backup = await wrapMasterKey(master, "correct horse", "ALICE", fast);
ok(b64(await unwrapMasterKey(backup, "correct horse", "ALICE")) === b64(master), "the password unwraps the master key (Argon2id)");
await rejects(unwrapMasterKey(backup, "wrong", "ALICE"), "a wrong password doesn't");
try {
  await unwrapMasterKey(backup, "correct horse", "BOB");
  ok(false, "a backup is bound to its account");
} catch (err) {
  ok(err instanceof WrongPasswordError, "a backup is bound to its account");
}

// ---------- safety numbers ----------

const sn1 = await safetyNumber({ userId: "ALICE", identity: alice.identity.pub }, { userId: "BOB", identity: bob.identity.pub });
const sn2 = await safetyNumber({ userId: "BOB", identity: bob.identity.pub }, { userId: "ALICE", identity: alice.identity.pub });
ok(sn1.digits === sn2.digits && /^\d{60}$/.test(sn1.digits) && sn1.groups.length === 12, "both people see the same 60-digit safety number");
const sn3 = await safetyNumber({ userId: "ALICE", identity: alice.identity.pub }, { userId: "BOB", identity: mallory.identity.pub });
ok(sn3.digits !== sn1.digits, "a substituted key changes the safety number");

console.log(fails ? `\n${fails} FAILED` : "\nall passed");
process.exit(fails ? 1 : 0);
