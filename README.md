# Messagerie sécurisée : RSA-OAEP, AES-GCM et RSA-PSS

Projet final du cours 8INF874. Le but est une messagerie simplifiée où AES-GCM chiffre les
messages, RSA-OAEP protège la clé de session et RSA-PSS authentifie l'expéditeur. Le projet
contient deux parties :

1. Le schéma RSA demandé par l'énoncé (`lib/e2ee/rsa.ts`), avec ses tests d'attaque, une démo en
   ligne de commande et des mesures de performance.
2. Une messagerie web complète (Next.js) chiffrée de bout en bout avec X3DH et le Double Ratchet.
   Elle sert d'extension : forward secrecy, multi-appareil, groupes, stockage local protégé. Elle
   sert aussi de point de comparaison avec RSA.

Toute la cryptographie passe par WebCrypto, dans le navigateur comme sous Node. Aucune primitive
n'est codée à la main.

## Lancer le projet

```
npm install
npm run demo:rsa        # démo commentée du schéma RSA et des attaques
npm run test:rsa        # tests du schéma RSA (65 tests)
npm run bench           # mesures RSA vs courbes elliptiques (-- --quick pour aller vite)
npm run test:unit       # tests unitaires RSA, X3DH et Double Ratchet
```

La démo accepte `-- --fast` (clés de 2048 bits) et `-- --step` (pause entre les étapes). Elle
s'arrête avec un code d'erreur si une attaque réussit.

Pour la messagerie web :

```
npm run dev             # puis http://localhost:3000
npm run build && npm test   # tous les tests, y compris de bout en bout
```

Pour essayer à deux, ouvrir une deuxième fenêtre privée avec un autre compte, puis écrire à
l'identifiant ou au nom d'utilisateur du premier, ou créer une équipe dans Paramètres > Équipe et
partager le code d'invitation. Les données vont dans `data/` (ignoré par git). En production, il
faut servir l'application en HTTPS, car X25519 et Ed25519 ne fonctionnent dans WebCrypto qu'en
contexte sécurisé (`localhost` compte comme tel).

## Scénario et modèle de menace

Alice écrit à Bob en passant par un serveur relais. Le relais n'est pas digne de confiance : il
voit tous les paquets et peut les lire, les modifier, les rejouer, les rediriger, en injecter de
nouveaux et publier de fausses clés publiques. L'attaquant (Mallory) possède aussi une identité
valide sur le système. On suppose en revanche que les clés privées d'Alice et de Bob ne sont pas
compromises, et qu'ils peuvent comparer une empreinte par un autre canal (en personne, par
téléphone).

## Le schéma RSA

### Primitives

| Rôle | Primitive |
|---|---|
| Chiffrement du contenu | AES-256-GCM, tag de 128 bits |
| Transport de la clé de session | RSA-OAEP-3072, SHA-256 |
| Signature des paquets | RSA-PSS-3072, SHA-256, sel de 32 octets |
| Empreintes des identités | SHA-256 |

### Architecture

Chaque identité possède deux paires RSA : une pour déchiffrer (OAEP), une pour signer (PSS). Les
clés privées sont des `CryptoKey` non exportables.

`RsaSender` garde une session par destinataire. Une session, c'est une clé AES tirée au hasard et
un compteur de messages. La clé change après 100 messages ou une heure (paramétrable), ou si la
clé publique du destinataire change.

`RsaReceiver` vérifie, déchiffre et refuse les rejeux. Il traite les paquets un par un, pour que
deux paquets identiques reçus en même temps ne puissent pas passer tous les deux le contrôle
anti-rejeu.

L'annuaire de clés est une fonction qui renvoie la clé épinglée de chaque expéditeur.

### Format d'un paquet

```
h    = { v, from, to, sid, seq, ts }                 en clair, authentifié
ek   = RSA-OAEP(clé publique de to, K, label = from | to | sid)    seulement si seq = 0
ct   = AES-GCM(K, nonce = 32 bits à zéro | seq sur 64 bits, message, AAD = h)
sig  = RSA-PSS(clé privée de from, h | ek | ct)
```

`sid` identifie la session, `seq` est le numéro du message dans la session, `ts` l'heure d'envoi
en millisecondes. Chaque champ est encodé avec un préfixe de longueur, si bien que deux en-têtes
différents ne donnent jamais les mêmes octets.

À la réception, les vérifications se font dans cet ordre : le destinataire est bien moi, j'ai une
clé épinglée pour l'expéditeur, l'horodatage est à moins de 5 minutes de mon horloge, la
signature PSS est valide, puis déballage de K par OAEP (premier paquet de la session), `seq` plus
grand que le dernier vu, et enfin déchiffrement GCM. L'état du récepteur ne change que si tout a
réussi.

### Justification des choix

| Choix | Raison |
|---|---|
| Chiffrement hybride | RSA ne chiffre qu'un bloc de moins de 384 octets et ses opérations privées coûtent cher. AES-GCM dépasse 3 Gio/s (voir les mesures). RSA ne sert donc qu'à protéger les 32 octets de K. |
| AES-256-GCM | Chiffrement authentifié : confidentialité et intégrité en une seule passe, avec des données associées pour lier les métadonnées au chiffré. |
| OAEP plutôt que PKCS#1 v1.5 | PKCS#1 v1.5 est vulnérable à l'attaque de Bleichenbacher par oracle de padding. OAEP est prouvé IND-CCA2 dans le modèle de l'oracle aléatoire. |
| PSS plutôt que PKCS#1 v1.5 | PSS est probabiliste et possède une preuve de sécurité serrée. Le sel fait la taille du haché, comme le recommande la RFC 8017. |
| RSA-3072, e = 65537 | 3072 bits donnent environ 128 bits de sécurité (NIST SP 800-57), le même niveau qu'AES-128 ou X25519. Les clés publiques de moins de 2048 bits ou avec un autre exposant sont refusées. |
| Deux paires par identité | Une clé ne sert jamais à deux algorithmes. Chaque clé publique porte son algorithme (`RSA-OAEP-256` ou `PS256`), et une clé de signature présentée pour chiffrer est refusée. |
| Clés privées non exportables | Elles peuvent servir mais ne peuvent pas être lues, même par un script injecté dans la page. Elles se rangent telles quelles dans IndexedDB. |
| Chiffrer puis signer le paquet entier | Le récepteur vérifie la signature avant tout déchiffrement RSA. Une donnée non authentifiée n'atteint jamais OAEP, ce qui ferme la porte aux attaques par oracle de padding (Manger). |
| Expéditeur et destinataire liés trois fois | Ils figurent dans les octets signés, dans l'AAD de GCM et dans le label OAEP. Si Mallory retire la signature d'Alice et re-signe le paquet à son nom, le label et l'AAD ne correspondent plus et rien ne se déchiffre. |
| Nonce égal au compteur | GCM est cassé si un couple (clé, nonce) se répète : on obtient le XOR des deux messages et on peut forger des tags. Comme K est neuf à chaque session et que le nonce est le numéro du message, la répétition est impossible par construction. Le récepteur recalcule le nonce à partir de `seq`, qui est signé, au lieu de le lire sur le réseau. |
| Compteur et horodatage contre le rejeu | Le compteur strictement croissant refuse les doublons et les vieux messages d'une session. L'horodatage protège un récepteur qui a perdu son état après un redémarrage. |
| Rotation de K | Limite la quantité de données chiffrées sous une même clé et la portée d'une clé de session compromise. |
| Empreintes | 64 chiffres hexadécimaux calculés sur l'identité, à comparer par un autre canal. C'est la seule défense contre un annuaire qui substitue des clés. |

## Attaques testées

Les tests (`tests/unit/rsa.test.mts`) vérifient le motif exact du refus, pas seulement qu'une
erreur a eu lieu. La démo (`npm run demo:rsa`) rejoue les mêmes attaques en les commentant.

| Attaque | Résultat |
|---|---|
| Bit modifié dans le chiffré, la signature, l'en-tête ou le tag GCM | refusé, signature invalide |
| Chiffré modifié puis re-signé avec une clé valide | refusé par GCM (défense en profondeur) |
| `seq` modifié pour changer le nonce | refusé, signature invalide |
| Même paquet renvoyé, premier paquet d'une session rejoué, vieux paquet livré après un plus récent | refusé comme rejeu |
| Même paquet soumis trois fois en parallèle | accepté une seule fois |
| Vieux paquet envoyé à un récepteur qui a redémarré, paquet daté du futur | refusé, horodatage hors fenêtre |
| Mallory signe avec sa clé en se présentant comme Alice | refusé, la clé épinglée d'Alice ne valide pas |
| Mallory vole un paquet d'Alice et le re-signe à son nom | refusé, K et le contenu ne se déchiffrent pas |
| Mallory injecte un message dans la session d'Alice | refusé, la session appartient à Alice |
| Expéditeur sans clé épinglée | refusé |
| Paquet pour Bob livré à Carol, ou destinataire réécrit | refusé |
| L'annuaire remplace la clé de Bob par celle de Mallory | l'empreinte change. Si Alice ne la vérifie pas, Mallory lit le message (démontré), et Bob ne peut pas le déchiffrer |
| Nonce GCM réutilisé (démonstration sur GCM seul) | le XOR des chiffrés révèle le XOR des messages |
| Clé de 1024 bits, exposant autre que 65537, clé de signature utilisée pour chiffrer | refusé |

## Extension : la messagerie à courbes elliptiques

La messagerie web (`lib/e2ee/`, `lib/client/e2ee/`) utilise le protocole de Signal plutôt que RSA.
Le serveur (`lib/server/e2ee.ts`, `app/api/e2ee/`) n'est qu'un annuaire de clés et un relais : il
ne stocke que des clés publiques et des chiffrés.

- Identité : une clé de signature Ed25519 et une clé X25519 signée par la première.
- Sessions : X3DH pour démarrer, puis le Double Ratchet, une session par paire d'appareils. Chaque
  clé de message est effacée après usage, ce qui donne la forward secrecy et la protection contre
  le rejeu. Les messages hors ordre sont gérés.
- Messages : chiffrés une fois avec une clé AES-256-GCM neuve, envoyée à chaque appareil
  destinataire dans sa session. Les métadonnées (conversation, expéditeur, identifiant du
  message) sont liées par l'AAD.
- Multi-appareil et groupes : chaque navigateur est un appareil. Le serveur refuse un message qui
  n'atteint pas tous les appareils de tous les destinataires. Les conversations de groupe
  utilisent le même mécanisme.
- Pièces jointes et messages vocaux : chiffrés avec leur propre clé avant l'envoi.
- Confiance : identités épinglées au premier contact, et un numéro de sécurité de 60 chiffres
  (avec QR code) par conversation. Si l'identité d'un contact vérifié change, l'envoi est bloqué
  jusqu'à confirmation.
- Stockage local : une clé maîtresse aléatoire, chiffrée par le mot de passe avec Argon2id, dont
  dérivent toutes les autres clés par HKDF. L'état des sessions est scellé dans IndexedDB sous une
  clé d'appareil non exportable.

Un mot de passe oublié se réinitialise avec `npm run admin -- reset-password <utilisateur>`. Le
serveur n'a jamais eu les clés : l'application demande alors l'ancien mot de passe pour retrouver
l'historique, ou propose de repartir avec de nouvelles clés.

## Mesures : RSA-OAEP contre ECDHE

Médianes en millisecondes, obtenues avec `npm run bench` sous Node 22 (WebCrypto, donc OpenSSL),
Windows x64.

Génération d'une paire de clés :

| RSA-2048 | RSA-3072 | RSA-4096 | X25519 | Ed25519 |
|---|---|---|---|---|
| 24 | 80 | 174 | 0,07 | 0,07 |

Établissement d'une clé de session de 256 bits :

| Méthode | Émetteur | Récepteur | Octets envoyés |
|---|---|---|---|
| RSA-OAEP-2048 | 0,055 | 0,22 | 256 |
| RSA-OAEP-3072 | 0,069 | 0,56 | 384 |
| RSA-OAEP-4096 | 0,085 | 1,15 | 512 |
| X25519 éphémère et HKDF | 0,20 | 0,11 | 32 |

Signature de 1 Kio :

| Algorithme | Signer | Vérifier | Taille de la signature |
|---|---|---|---|
| RSA-PSS-2048 | 0,22 | 0,054 | 256 octets |
| RSA-PSS-3072 | 0,55 | 0,068 | 384 octets |
| RSA-PSS-4096 | 1,10 | 0,088 | 512 octets |
| Ed25519 | 0,054 | 0,10 | 64 octets |

AES-256-GCM chiffre 1 Kio en 0,04 ms et dépasse 3 Gio/s à partir de 1 Mio.

Paquet complet du schéma RSA-3072 pour un message de 100 octets :

| | Envoi | Réception | Taille en JSON |
|---|---|---|---|
| Premier paquet de la session | 0,84 | 0,81 | 1302 octets |
| Paquets suivants | 0,64 | 0,19 | 782 octets |

Surcoût cryptographique par message, en octets bruts : 784 pour le premier paquet RSA-3072, 400
pour les suivants, 112 avec X25519 et Ed25519.

Analyse :

- Le coût de RSA vient des opérations privées (déchiffrer, signer), qui croissent à peu près
  comme le cube de la taille de clé : elles sont cinq fois plus lentes en 4096 bits qu'en 2048.
  Les opérations publiques restent rapides grâce à l'exposant 65537.
- Générer une clé RSA est environ mille fois plus lent qu'en X25519. C'est ce qui rend les clés
  éphémères, et donc la forward secrecy, peu pratiques avec RSA, alors qu'elles vont de soi avec
  ECDHE.
- À sécurité égale, les courbes elliptiques envoient sept fois moins d'octets de surcoût et ont
  des clés publiques douze fois plus petites (32 octets contre 384).
- Garder K pendant une session divise environ par trois le coût de réception, puisqu'on évite le
  déchiffrement OAEP, et réduit la taille des paquets. En contrepartie, une clé compromise expose
  plus de messages : c'est le compromis réglé par la rotation.
- AES-GCM est négligeable à côté de RSA, ce qui justifie le chiffrement hybride.

## Limites

- Le schéma RSA n'a pas de forward secrecy. Quelqu'un qui obtient plus tard la clé privée OAEP de
  Bob et qui a gardé les paquets peut tout déchiffrer. C'est la raison d'être du Double Ratchet
  dans la messagerie.
- Les paquets RSA doivent arriver dans l'ordre. K ne voyage que dans le premier paquet d'une
  session : s'il se perd, les suivants sont illisibles, et un paquet en retard est refusé comme
  rejeu. Le Double Ratchet, lui, accepte les messages hors ordre.
- La confiance repose sur l'épinglage au premier contact et la comparaison des empreintes. Il n'y
  a pas d'infrastructure à clés publiques.
- L'en-tête des paquets (expéditeur, destinataire, heure) est authentifié mais pas chiffré.
- Le récepteur RSA garde le compteur de toutes les sessions reçues. En oublier une permettrait de
  rejouer son premier paquet tant qu'il est dans la fenêtre de 5 minutes. Une version réelle
  purgerait les sessions inactives depuis plus longtemps que la durée de rotation plus la
  fenêtre.
- Le schéma RSA est démontré par les tests, la démo et les mesures, mais la messagerie web ne
  l'utilise pas : elle repose sur X3DH et le Double Ratchet.

## Organisation du code

| Chemin | Contenu |
|---|---|
| `lib/e2ee/rsa.ts` | schéma RSA : clés, paquets, émetteur, récepteur |
| `lib/e2ee/primitives.ts` | AES-GCM, X25519, Ed25519, HKDF, HMAC, SHA-256 |
| `lib/e2ee/x3dh.ts`, `ratchet.ts`, `sessions.ts` | X3DH et Double Ratchet |
| `lib/e2ee/content.ts`, `backup.ts`, `safety.ts` | contenu des messages, clé maîtresse, numéros de sécurité |
| `lib/client/e2ee/` | moteur côté navigateur, stockage IndexedDB |
| `lib/server/`, `app/api/` | annuaire de clés, relais, comptes |
| `tests/unit/rsa.test.mts` | tests du schéma RSA et des attaques |
| `tests/unit/e2ee.test.mts` | tests de X3DH, du Double Ratchet, de l'archive |
| `tests/e2e/` | tests de bout en bout contre un serveur temporaire |
| `scripts/demo-rsa.mts`, `scripts/bench.mts` | démo et mesures |
