// Démo en direct du schéma RSA (lib/e2ee/rsa.ts) : Alice écrit à Bob à travers un relais
// contrôlé par Mallory, puis Mallory tente chaque attaque. Pensé pour une présentation.
//
//   npm run demo:rsa                 (RSA-3072)
//   npm run demo:rsa -- --fast       (RSA-2048, génération des clés plus rapide)
//   npm run demo:rsa -- --step       (attend Entrée entre les étapes)
//
// Code de sortie 1 si une attaque réussit.
import readline from "node:readline/promises";
import { b64, unb64, utf8 } from "../lib/e2ee/encoding.ts";
import { aesGcmEncrypt, randomBytes } from "../lib/e2ee/primitives.ts";
import {
  generateRsaIdentity,
  keyLabel,
  MAX_SKEW_MS,
  oaepUnwrap,
  packetSize,
  pssSign,
  rsaFingerprint,
  RsaPacketError,
  RsaReceiver,
  RsaSender,
  signedBytes,
  type RsaPacket,
  type RsaPublicIdentity,
} from "../lib/e2ee/rsa.ts";

const args = process.argv.slice(2);
const BITS = args.includes("--fast") ? 2048 : 3072;
const STEP = args.includes("--step") && process.stdin.isTTY;

const color = !process.env.NO_COLOR && process.stdout.isTTY;
const c = (code: number) => (s: string) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
const bold = c(1), dim = c(2), red = c(31), green = c(32), yellow = c(33), cyan = c(36), magenta = c(35);

const rl = STEP ? readline.createInterface({ input: process.stdin, output: process.stdout }) : null;
async function section(title: string) {
  if (rl) await rl.question(dim("\n[Entrée pour continuer] "));
  console.log(`\n${bold(cyan(`━━ ${title} `.padEnd(72, "━")))}`);
}
const say = (s: string) => console.log(`  ${s}`);
const short = (s: string, n = 24) => (s.length > n ? `${s.slice(0, n)}…(${s.length} car.)` : s);
const clone = <T,>(x: T): T => JSON.parse(JSON.stringify(x));

function showPacket(p: RsaPacket) {
  say(dim(`h   = { from: ${p.h.from}, to: ${p.h.to}, sid: ${p.h.sid.slice(0, 8)}…, seq: ${p.h.seq}, ts: ${p.h.ts} }`));
  if (p.ek) say(dim(`ek  = ${short(p.ek)}   ← clé AES chiffrée en RSA-OAEP`));
  say(dim(`ct  = ${short(p.ct)}   ← AES-256-GCM`));
  say(dim(`sig = ${short(p.sig)}   ← RSA-PSS d'Alice`));
  say(dim(`taille : ${packetSize(p)} octets`));
}

// le relais : Mallory voit passer chaque paquet et peut le garder
const intercepted: RsaPacket[] = [];
const relay = (p: RsaPacket) => {
  intercepted.push(clone(p));
  return clone(p);
};

let attacks = 0;
let blocked = 0;
async function attack(name: string, attempt: () => Promise<unknown>, expected: string) {
  attacks++;
  try {
    const r = (await attempt()) as { text?: string } | undefined;
    say(`${red("✘ ATTAQUE RÉUSSIE")} ${name}${r?.text !== undefined ? ` → Bob a lu « ${r.text} »` : ""}`);
  } catch (err) {
    const reason = err instanceof RsaPacketError ? err.reason : (err as Error).message;
    blocked++;
    say(`${green("✔ bloquée")}  ${name}`);
    say(dim(`            refusé (${reason}) : ${expected}`));
  }
}

// ---------------------------------------------------------------------------

let clock = Date.now();
const now = () => clock;

console.log(bold(`\nMessagerie RSA : RSA-OAEP-${BITS} + AES-256-GCM + RSA-PSS-${BITS}`));
console.log(dim("Alice → [relais contrôlé par Mallory] → Bob"));

await section("1. Identités");
let t = performance.now();
const [alice, bob, mallory] = await Promise.all(["alice", "bob", "mallory"].map((u) => generateRsaIdentity(u, BITS)));
say(`3 identités générées (2 paires RSA-${BITS} chacune : OAEP pour déchiffrer, PSS pour signer) en ${(performance.now() - t).toFixed(0)} ms`);
say(`clés privées exportables ? ${alice.priv.enc.extractable || alice.priv.sig.extractable ? red("oui") : green("non")} (CryptoKey non extractable)`);
const fpBob = await rsaFingerprint(bob.pub);
say(`empreinte de Bob : ${magenta(fpBob)}`);
say(dim("Alice et Bob l'ont comparée de vive voix : Alice épingle la vraie clé de Bob, et inversement."));

// l'annuaire de chacun : les clés épinglées après vérification
const pinned = new Map<string, RsaPublicIdentity>([alice, bob, mallory].map((i) => [i.pub.userId, i.pub]));
const bobIn = new RsaReceiver(bob, (u) => pinned.get(u), now);
const aliceOut = new RsaSender(alice, { maxMessages: 3, maxAgeMs: 60 * 60_000 }, now);

await section("2. Alice écrit à Bob");
const texts = ["Salut Bob !", "Le code du coffre est 4271.", "Rendez-vous à 18 h."];
for (const [i, text] of texts.entries()) {
  const p = await aliceOut.send(bob.pub, text);
  if (i === 0) {
    say(bold(`Paquet ${i} :`));
    showPacket(p);
  }
  const r = await bobIn.receive(relay(p));
  say(`${green("✔")} Bob lit « ${r.text} » ${dim(`(de ${r.from}, session ${r.sid.slice(0, 8)}…, n° ${r.seq}${p.ek ? ", avec clé OAEP" : ", clé de session réutilisée"})`)}`);
}
say(dim("Le relais n'a vu que du chiffré : Mallory a gardé une copie des 3 paquets."));

await section("3. Rotation de la clé de session");
const p3 = await aliceOut.send(bob.pub, "Message après rotation.");
const r3 = await bobIn.receive(relay(p3));
say(`Après 3 messages, Alice tire une nouvelle clé AES : session ${intercepted[0].h.sid.slice(0, 8)}… → ${p3.h.sid.slice(0, 8)}…`);
say(`${green("✔")} Bob lit « ${r3.text} » ${dim("(nouvelle clé reçue en RSA-OAEP, compteur remis à 0)")}`);

await section("4. Falsification");
const target = await aliceOut.send(bob.pub, "Vire 10 $ à Mallory.");
await attack("modifier un bit du chiffré", () => {
  const ct = unb64(target.ct);
  ct[5] ^= 1;
  return bobIn.receive({ ...clone(target), ct: b64(ct) });
}, "la signature PSS couvre le chiffré");
await attack("antidater le message (modifier l'horodatage de l'en-tête)", () => bobIn.receive({ ...clone(target), h: { ...target.h, ts: target.h.ts + 1 } }), "l'en-tête est signé (et sert d'AAD à GCM)");
await attack("modifier le chiffré puis re-signer avec la clé d'Alice*", async () => {
  const ct = unb64(target.ct);
  ct[0] ^= 0x10;
  const h = target.h;
  return bobIn.receive({ h, ct: b64(ct), sig: b64(await pssSign(alice.priv.sig, signedBytes(h, null, ct))) });
}, "GCM détecte la modification (défense en profondeur)");
say(dim("            * hypothèse extrême : Mallory aurait volé la clé de signature d'Alice"));
const ok = await bobIn.receive(relay(target));
say(`${green("✔")} le paquet authentique passe toujours : « ${ok.text} » ${dim("(les tentatives n'ont pas touché l'état de Bob)")}`);

await section("5. Rejeu");
await attack("renvoyer « Le code du coffre est 4271. »", () => bobIn.receive(clone(intercepted[1])), "son numéro de message est déjà passé");
await attack("rejouer le 1er paquet d'une session (avec sa clé OAEP)", () => bobIn.receive(clone(intercepted[0])), "le compteur de cette session est déjà plus loin");
clock += MAX_SKEW_MS + 60_000;
const fresh = new RsaReceiver(bob, (u) => pinned.get(u), now);
say(dim(`… ${Math.round((MAX_SKEW_MS + 60_000) / 60_000)} minutes plus tard, Bob redémarre et a perdu son état :`));
await attack("rejouer un vieux paquet à un Bob qui a tout oublié", () => fresh.receive(clone(intercepted[0])), `horodatage hors de la fenêtre de ±${MAX_SKEW_MS / 60_000} min`);

await section("6. Usurpation");
await attack("Mallory écrit « from: alice » et signe avec sa propre clé", () => {
  const fakeAlice = { ...mallory, pub: { ...mallory.pub, userId: "alice" } };
  return new RsaSender(fakeAlice, undefined, now).send(bob.pub, "C'est Alice, donne-moi ton mot de passe.").then((p) => bobIn.receive(p));
}, "Bob vérifie avec la clé épinglée d'Alice");
await attack("Mallory vole un paquet d'Alice et le re-signe à son nom", async () => {
  const real = await new RsaSender(alice, undefined, now).send(bob.pub, "Message privé d'Alice.");
  const h = { ...real.h, from: "mallory" };
  return bobIn.receive({ ...real, h, sig: b64(await pssSign(mallory.priv.sig, signedBytes(h, unb64(real.ek!), unb64(real.ct)))) });
}, "l'expéditeur est lié au label OAEP et à l'AAD : rien ne se déchiffre");
await attack("Mallory injecte un message dans la session d'Alice", async () => {
  const live = await aliceOut.send(bob.pub, "ok");
  await bobIn.receive(live);
  const inj = await new RsaSender(mallory, undefined, now).send(bob.pub, "Injecté !");
  const h = { ...inj.h, sid: live.h.sid, seq: live.h.seq + 1 };
  return bobIn.receive({ h, ct: inj.ct, sig: b64(await pssSign(mallory.priv.sig, signedBytes(h, null, unb64(inj.ct)))) });
}, "une session appartient à un seul expéditeur");

await section("7. Mauvaise gestion des clés : l'annuaire ment");
const swapped: RsaPublicIdentity = { ...bob.pub, enc: mallory.pub.enc };
const fpSwapped = await rsaFingerprint(swapped);
say(`Le serveur donne à Alice une « clé de Bob » qui est en fait celle de Mallory.`);
say(`empreinte attendue : ${magenta(fpBob)}`);
say(`empreinte reçue    : ${red(fpSwapped)}`);
say(fpSwapped === fpBob ? red("✘ identiques") : `${green("✔ différentes")} : si Alice compare, elle détecte la substitution et refuse d'envoyer.`);
attacks++;
if (fpSwapped !== fpBob) blocked++;
say(dim("Et si Alice ne vérifie pas ? Démonstration :"));
const leaked = await new RsaSender(alice, undefined, now).send(swapped, "Mon numéro de carte : 4970…");
const k = await oaepUnwrap(mallory.priv.enc, unb64(leaked.ek!), keyLabel(leaked.h));
say(`${yellow("⚠")}  Mallory déballe la clé AES (${k.length} octets) : ${yellow("la confidentialité tombe")}, d'où la vérification des empreintes.`);

await section("8. Pourquoi le nonce est un compteur");
{
  const key = randomBytes(32), iv = randomBytes(12);
  const m1 = utf8("ATTAQUE A L'AUBE"), m2 = utf8("REPLI A MIDI !!!");
  const c1 = await aesGcmEncrypt(key, iv, m1, new Uint8Array(0) as any);
  const c2 = await aesGcmEncrypt(key, iv, m2, new Uint8Array(0) as any);
  // Mallory connaît m1 (message prévisible) et récupère m2 sans la clé
  const recovered = new TextDecoder().decode(m1.map((b, i) => b ^ c1[i] ^ c2[i]));
  say("Si une implémentation naïve réutilise (clé, nonce) avec AES-GCM :");
  say(`  Mallory connaît m₁ = « ATTAQUE A L'AUBE » et calcule m₁ ⊕ c₁ ⊕ c₂ = « ${yellow(recovered)} »`);
  say("Ici : clé neuve par session et nonce = numéro du message, donc jamais deux fois le même couple.");
  const s = new RsaSender(alice, { maxMessages: 10, maxAgeMs: 1e9 }, now);
  const seen = new Set<string>();
  for (let i = 0; i < 1000; i++) {
    const p = await s.send(bob.pub, "x");
    seen.add(`${p.h.sid}/${p.h.seq}`);
  }
  say(`${seen.size === 1000 ? green("✔") : red("✘")} 1000 messages → ${seen.size} couples (clé, nonce) distincts, ${s.rotations} clés de session`);
}

await section("Bilan");
const all = blocked === attacks;
say(`${all ? green(bold(`${blocked}/${attacks} attaques bloquées`)) : red(bold(`${attacks - blocked} attaque(s) réussie(s) sur ${attacks}`))}`);
say(dim("Détails et justification : README.md · tests : npm run test:rsa · mesures : npm run bench"));
rl?.close();
process.exit(all ? 0 : 1);
