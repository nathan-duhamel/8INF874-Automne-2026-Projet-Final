import type en from "../en/messages";
import type { Translation } from "../core";

export default {
  ownId: "C'est votre propre identifiant. Partagez-le pour que les autres puissent vous écrire",
  yourId: "Votre identifiant (partagez-le pour recevoir des messages)",
  copyId: "Copier votre identifiant",
  placeholder: "Identifiant ou nom d'utilisateur",
  placeholderLabel: "Identifiant ou nom d'utilisateur à qui écrire",
  chat: "Discuter",
  messageName: "Écrire à {name}",
  copyUserId: "Copier l'identifiant",
  conversations: "Conversations",
  team: "équipe",
  sentAttachment: "A envoyé une pièce jointe",
  you: "Vous",
  youPrefix: "Vous : ",
  teamChat: "La discussion de groupe de votre équipe",
  loading: "Chargement des conversations...",
  none: "Aucune conversation pour le moment",
  noneHint: "Saisissez l'identifiant de quelqu'un ci-dessus pour en commencer une.",
  openChat: "Ouvrir la discussion",
  markRead: "Marquer comme lu",
  preview: {
    voice: "Message vocal",
    voiceLength: "Message vocal ({length})",
    photos: "{count} photos",
    photo: "Photo",
    video: "Vidéo",
    encrypted: "Message chiffré",
    deleted: "Message supprimé",
    unreadable: "Message chiffré (illisible ici)",
  },
} satisfies Translation<typeof en>;
