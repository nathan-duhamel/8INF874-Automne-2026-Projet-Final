import type en from "../en/errors";
import type { Translation } from "../core";

export default {
  unreachable: "Impossible de joindre le serveur",
  generic: "Une erreur s'est produite",
  noKeys: "Il n'y a aucune clé à récupérer",
  undecryptable: "Ce message n'a pas pu être déchiffré",
  undecryptableHere: "Ce message n'a pas pu être déchiffré sur cet appareil",
  identityMismatch: "L'identité de l'expéditeur ne correspond pas à ses clés publiées",
  devicesUnreachable: "Impossible de joindre tous les appareils. Réessayez.",
  noRecipientKeys: "Aucune clé pour l'un des appareils du destinataire",
  codeChanged: "Le code de sécurité de ce contact a changé. Vérifiez-le avant d'envoyer.",
  storageOpen: "Impossible d'ouvrir le stockage de ce navigateur",
  storage: "Erreur de stockage",
  fileGone: "Ce fichier n'est plus disponible",
  downloadFailed: "Impossible de télécharger le fichier",
  voiceUnsupported: "Les messages vocaux ne sont pas pris en charge par ce navigateur",
  micDenied: "Autorisez l'accès au micro pour enregistrer un message vocal",
} satisfies Translation<typeof en>;
