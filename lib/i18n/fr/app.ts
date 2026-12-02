import type en from "../en/app";
import type { Translation } from "../core";

export default {
  title: "CtrlEsc Messenger",
  tagline: "Chiffré de bout en bout",
  settings: "Paramètres",
  signOut: "Se déconnecter",
  pick: "Choisissez une conversation",
  pickHint: "Ou commencez-en une avec l'identifiant ou le nom d'utilisateur de quelqu'un. Tout ce que vous envoyez est d'abord chiffré sur cet appareil.",
  back: "Retour aux conversations",
  close: "Fermer",
  presence: {
    online: "En ligne",
    offline: "Hors ligne",
    lastSeen: "Vu {time}",
  },
  sections: {
    account: "Compte",
    encryption: "Chiffrement",
    team: "Équipe",
  },
  unreadTitle: "({count}) CtrlEsc Messenger",
} satisfies Translation<typeof en>;
