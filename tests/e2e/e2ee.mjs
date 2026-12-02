// End-to-end encryption, as the server sees it: the key directory, one-time
// prekeys, fan-out to every device, the relay, the history archive, several
// devices per account, and encrypted attachments. The server must only ever hold
// public keys and ciphertext.
import Database from "better-sqlite3";
import { secureClient } from "./e2ee-client.mjs";
import { BASE, client, done, ok, suffix, wait } from "./helpers.mjs";
import { generateIdentity } from "../../lib/e2ee/x3dh.ts";
import { wrapMasterKey } from "../../lib/e2ee/backup.ts";
import { newDevice } from "../../lib/e2ee/sessions.ts";
import { b64url } from "../../lib/e2ee/encoding.ts";
import { randomBytes } from "../../lib/e2ee/primitives.ts";

const sfx = suffix();
const PW = "correct-horse-battery";
const alice = client(), bob = client(), bob2 = client(), carol = client(), dave = client();
const ids = {};
for (const [k, c] of [["alice", alice], ["bob", bob], ["carol", carol], ["dave", dave]]) {
  const r = await c.req("/api/auth/register", { username: `${k}_${sfx}`, password: PW });
  ids[k] = r.data.user.id;
}
await bob2.req("/api/auth/login", { username: `bob_${sfx}`, password: PW });

// ---------- account setup ----------

let r = await alice.req("/api/e2ee/account");
ok(r.status === 200 && r.data.account === null, "no encryption account before setup");

const id = await generateIdentity();
const keyBackup = await wrapMasterKey(randomBytes(32), PW, ids.alice, { m: 19456, t: 1, p: 1 });
r = await alice.req("/api/e2ee/account", { password: "wrong password", identity: id.pub, keyBackup, identityBackup: "AAAA" });
ok(r.status === 403, "setting up keys needs the account password");
const other = await generateIdentity();
r = await alice.req("/api/e2ee/account", { password: PW, identity: { ...id.pub, dh: other.pub.dh }, keyBackup, identityBackup: "AAAA" });
ok(r.status === 400, "an identity whose DH key isn't signed by its signing key is refused");

const sa = await secureClient(alice, ids.alice, PW);
r = await alice.req("/api/e2ee/account", { password: PW, identity: id.pub, keyBackup, identityBackup: "AAAA" });
ok(r.status === 409 && r.data.code === "ACCOUNT_EXISTS", "an identity can't be silently replaced (needs an explicit reset)");
r = await alice.req("/api/e2ee/account");
ok(!r.text.includes('"d"'), "the server holds no private key material in the clear");

// ---------- devices and prekeys ----------

const fakeId = b64url(randomBytes(16));
const fake = await newDevice(other, ids.alice, fakeId, 2);
r = await alice.req("/api/e2ee/devices", { id: fakeId, spk: fake.spk, preKeys: fake.preKeys });
ok(r.status === 400, "a device whose signed prekey isn't signed by the account's identity is refused");

const sb = await secureClient(bob, ids.bob, PW, { preKeys: 2 });
r = await carol.req(`/api/e2ee/keys/${ids.bob}`);
const opk1 = r.data.devices?.[0]?.opk?.id;
r = await carol.req(`/api/e2ee/keys/${ids.bob}`);
const opk2 = r.data.devices?.[0]?.opk?.id;
r = await carol.req(`/api/e2ee/keys/${ids.bob}`);
ok(opk1 !== undefined && opk2 !== undefined && opk1 !== opk2, "each one-time prekey is handed out only once");
ok(r.status === 200 && r.data.devices[0].opk === null && r.data.devices[0].spk, "when they run out, the bundle still has the signed prekey");
r = await carol.req(`/api/e2ee/keys/${ids.bob}?identity=1`);
ok(r.status === 200 && r.data.identity.sig.crv === "Ed25519" && r.data.identity.dh.crv === "X25519", "the directory publishes the identity as JWKs");
r = await carol.req(`/api/e2ee/keys/${ids.carol}`);
ok(r.status === 404, "no directory entry before setup");

// ---------- sending: fan-out rules ----------

r = await sa.send({ kind: "dm", peerId: ids.carol }, "hello?");
ok(r.status === 409 && r.data.code === "NO_DEVICES", "messaging someone who has no encryption keys yet is refused, with a reason");

const sc = await secureClient(carol, ids.carol, PW);
r = await sa.send({ kind: "dm", peerId: ids.bob }, "for bob", { drop: [sb.deviceId] });
ok(r.status === 409 && r.data.code === "DEVICES_CHANGED" && r.data.devices[ids.bob]?.includes(sb.deviceId), "a message that leaves out one of the recipient's devices is refused, with the current list");

const bobStream = await bob.stream();
await wait(200);
r = await sa.send({ kind: "dm", peerId: ids.bob }, "secret: the vault code is 4721");
ok(r.status === 201, "a message with an envelope for every device is accepted");
const firstId = r.data.message.id;
const firstClientId = r.data.message.e2ee.clientId;

const db = process.env.E2E_DB ? new Database(process.env.E2E_DB, { readonly: true }) : null;
if (db) {
  const row = db.prepare("SELECT * FROM messages WHERE id = ?").get(firstId);
  ok(row.body === "" && !row.ciphertext.includes("4721") && !Buffer.from(row.ciphertext, "base64").toString("latin1").includes("4721"), "the database stores only ciphertext");
  const env = db.prepare("SELECT * FROM e2ee_envelopes WHERE message_id = ? AND kind = 'dm'").all(firstId);
  ok(env.length === 1 && !JSON.stringify(env).includes("4721"), "one envelope per recipient device, also opaque");
}

r = await alice.req(`/api/chat/${ids.bob}/messages`, await sa.buildMessage({ kind: "dm", peerId: ids.bob }, { v: 1, text: "again" }, { clientId: firstClientId }));
ok(r.status === 409 && r.data.code === "DUPLICATE", "a message ID can't be reused (no replay through the server)");

await wait(200);
ok(bobStream.events.some((e) => e.event === "message" && e.data.id === firstId && e.data.e2ee.wrappedKey === null && e.data.e2ee.sealedKey === null), "bob is notified, without any key in the event");

// ---------- relay and archive ----------

r = await carol.req(`/api/e2ee/inbox?device=${sb.deviceId}`);
ok(r.status === 404, "another user can't read someone's device inbox");
let got = await sb.sync();
ok(got.length === 1 && got[0].payload?.text === "secret: the vault code is 4721", "bob's device opens its envelope");
r = await bob.req(`/api/e2ee/inbox?device=${sb.deviceId}`);
ok(r.data.envelopes.length === 0, "delivered envelopes are deleted from the relay");
r = await bob.req(`/api/chat/${ids.alice}/messages`);
ok((await sb.open("dm", r.data.messages[0])).text.includes("4721"), "bob reads it again from his archive copy");

r = await carol.req("/api/e2ee/inbox", { device: sc.deviceId, ids: [], archive: [{ kind: "dm", messageId: firstId, wrapped: "AAAAAAAAAAAAAAAAAAAAAA==" }] });
r = await carol.req(`/api/e2ee/archive?kind=dm&ids=${firstId}`);
ok(Object.keys(r.data.keys).length === 0, "someone outside a conversation can't plant an archive entry for it");

// ---------- several devices per account ----------

const sb2 = await secureClient(bob2, ids.bob, PW);
ok(sb2.deviceId !== sb.deviceId, "signing in on another browser adds a second device to the same account");
r = await bob2.req(`/api/chat/${ids.alice}/messages`);
ok((await sb2.open("dm", r.data.messages[0])).text.includes("4721"), "...which reads the history through the archive (password-protected master key)");
r = await sa.send({ kind: "dm", peerId: ids.bob }, "to both of you", { devices: { [ids.bob]: [sb.deviceId] } });
ok(r.status === 409 && r.data.devices[ids.bob].length === 2, "new messages must now reach both of bob's devices");
r = await sa.send({ kind: "dm", peerId: ids.bob }, "to both of you");
ok(r.status === 201, "...and do");
const [g1] = await sb.sync();
const [g2] = await sb2.sync();
ok(g1?.payload?.text === "to both of you" && g2?.payload?.text === "to both of you", "each device decrypts its own envelope");

r = await bob.req(`/api/e2ee/devices/${sb2.deviceId}`, undefined, { method: "DELETE" });
ok(r.status === 200, "a device can be removed from the account");
r = await bob2.req(`/api/e2ee/inbox?device=${sb2.deviceId}`);
ok(r.status === 404 && r.data.code === "UNKNOWN_DEVICE", "a removed device is told so (and sets up again)");
r = await sa.send({ kind: "dm", peerId: ids.bob }, "only one device again");
ok(r.status === 201, "senders stop encrypting for removed devices");
await sb.sync();

// ---------- account copies: devices that weren't there when a message was sent ----------

r = await sa.send({ kind: "dm", peerId: ids.bob }, "while you were away", { accounts: [] });
ok(r.status === 409 && r.data.code === "DEVICES_CHANGED" && r.data.accounts?.includes(ids.bob), "a message without an account copy for the recipient is refused");
r = await sa.send({ kind: "dm", peerId: ids.bob }, "while you were away");
ok(r.status === 201, "a message with envelopes and an account copy is accepted");
const awayId = r.data.message.id;
if (db) {
  const rows = db.prepare("SELECT user_id, sealed FROM e2ee_archive WHERE kind = 'dm' AND message_id = ?").all(awayId);
  ok(rows.some((x) => x.user_id === ids.bob && x.sealed === 1) && rows.some((x) => x.user_id === ids.alice && x.sealed === 0), "the server keeps bob's account copy next to alice's archive copy");
}
const bob3 = client();
await bob3.req("/api/auth/login", { username: `bob_${sfx}`, password: PW });
const sb3 = await secureClient(bob3, ids.bob, PW);
const findAway = async () => (await bob3.req(`/api/chat/${ids.alice}/messages`)).data.messages.find((m) => m.id === awayId);
let away = await findAway();
ok(away.e2ee.wrappedKey === null && !!away.e2ee.sealedKey, "a browser bob signs in to later gets the account copy (it had no envelope)");
ok((await sb3.open("dm", away)).text === "while you were away", "...and reads the message from it");
away = await findAway();
ok(!!away.e2ee.wrappedKey && away.e2ee.sealedKey === null, "once read, the account copy is replaced by an archive copy");
ok((await sb.sync()).find((g) => g.messageId === awayId)?.payload?.text === "while you were away", "the device that was there still opens its own envelope");
away = await findAway();
ok((await sb3.open("dm", away)).text === "while you were away", "...without disturbing the archive copy");

const forged = await sa.buildMessage({ kind: "dm", peerId: ids.bob }, { v: 1, text: "forged" });
const raw = Buffer.from(forged.sealed[ids.bob], "base64");
raw[raw.length - 1] ^= 1;
forged.sealed[ids.bob] = raw.toString("base64");
r = await alice.req(`/api/chat/${ids.bob}/messages`, forged);
const forgedMsg = (await bob3.req(`/api/chat/${ids.alice}/messages`)).data.messages.find((m) => m.id === r.data.message?.id);
let rejected = false;
try {
  await sb3.open("dm", forgedMsg);
} catch {
  rejected = true;
}
ok(rejected, "an account copy whose signature doesn't verify is rejected");
await sb.sync();

r = await carol.req(`/api/e2ee/devices/${sc.deviceId}`, undefined, { method: "DELETE" });
r = await sa.send({ kind: "dm", peerId: ids.carol }, "nobody home");
ok(r.status === 201, "someone whose devices are all gone can still be messaged");
const sc2 = await secureClient(carol, ids.carol, PW);
const home = (await carol.req(`/api/chat/${ids.alice}/messages`)).data.messages.at(-1);
ok((await sc2.open("dm", home)).text === "nobody home", "...and reads it on their next sign-in");

// ---------- attachments ----------

const dm = { kind: "dm", peerId: ids.bob };
const file = randomBytes(50_000);
const up = await sa.upload(dm, file, { name: "evidence.png", mime: "image/png", kind: "image" });
ok(up.r.status === 201 && up.attachment, "an encrypted attachment uploads");
r = await fetch(`${BASE}/media/${up.attachment.id}`, { headers: { Cookie: dave.cookie } });
ok(r.status === 404, "someone outside the conversation can't download it");
r = await fetch(`${BASE}/media/${up.attachment.id}`, { headers: { Cookie: bob.cookie } });
const blob = new Uint8Array(await r.arrayBuffer());
ok(r.status === 200 && r.headers.get("content-type") === "application/octet-stream" && blob.length === file.length + 28, "the recipient downloads opaque bytes (nonce + ciphertext + tag)");
r = await sa.send(dm, "", { attachments: [up.attachment] });
ok(r.status === 201, "a message carrying the attachment's key is accepted");
const att = (await sb.sync()).find((g) => g.payload?.attachments);
ok(att?.payload?.attachments?.[0]?.id === up.attachment.id && att.payload.attachments[0].kind === "image", "bob gets the attachment's key and metadata inside the encrypted message");
r = await sa.send(dm, "", { attachments: [up.attachment] });
ok(r.status === 400, "an attachment can't be attached to a second message");
const forCarol = await sa.upload({ kind: "dm", peerId: ids.carol }, randomBytes(10));
r = await sa.send(dm, "", { attachments: [forCarol.attachment] });
ok(r.status === 400, "an attachment uploaded for one conversation can't be sent in another");
r = await bob.req(`/api/media/attachment?peer=${ids.alice}`, "not binary", { contentType: "text/plain" });
ok(r.status === 415, "attachments must be raw encrypted bytes");

// ---------- team chat: pairwise fan-out ----------

r = await alice.req("/api/team", { name: `Crypto ${sfx}` });
const teamId = r.data.team.id;
await bob.req("/api/team/join", { code: r.data.team.inviteCode });
await dave.req("/api/team/join", { code: r.data.team.inviteCode });
r = await alice.req("/api/e2ee/recipients?team=1");
ok(r.data.missing.length === 1 && r.data.missing[0] === ids.dave, "the team's recipients list shows who has no keys yet");
const team = { kind: "team", teamId };
r = await sa.send(team, "team secret");
ok(r.status === 201, "a team message reaches every member's devices");
const tm = await sb.sync();
ok(tm[0]?.payload?.text === "team secret", "teammates decrypt it over their own pairwise session");
const sd = await secureClient(dave, ids.dave, PW);
r = await dave.req("/api/team/chat");
const daveView = r.data.messages.find((m) => m.e2ee);
ok(daveView && daveView.e2ee.wrappedKey === null && daveView.e2ee.sealedKey === null, "a member who had no keys yet can't read what was sent before (no envelope, no account copy)");
r = await sa.send(team, "after dave's setup", { devices: { [ids.bob]: [sb.deviceId] } });
ok(r.status === 409 && r.data.devices[ids.dave]?.length === 1, "once dave has a device, team messages must include it");
r = await sa.send(team, "after dave's setup");
ok(r.status === 201 && (await sd.sync())[0]?.payload?.text === "after dave's setup", "...and dave reads them");
await dave.req("/api/team/leave", {});
r = await sa.send(team, "dave is gone", { devices: { [ids.bob]: [sb.deviceId], [ids.dave]: [sd.deviceId] } });
ok(r.status === 409, "a member who left can't be included any more");
r = await sa.send(team, "dave is gone");
ok(r.status === 201 && (await sd.sync()).length === 0, "and gets nothing after leaving");

// ---------- password change keeps history; reset doesn't ----------

r = await carol.req("/api/auth/password", { current: PW, next: "a-brand-new-password", keyBackup: { v: 1 } });
ok(r.status === 400, "a malformed key backup is refused with the password change");

bobStream.close();
done();
