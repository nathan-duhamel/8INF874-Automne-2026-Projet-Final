import type en from "../en/auth";
import type { Translation } from "../core";

export default {
  signIn: "Se connecter",
  createAccount: "Créer un compte",
  username: "Nom d'utilisateur",
  password: "Mot de passe",
  confirmPassword: "Confirmer le mot de passe",
  mismatch: "Les mots de passe ne correspondent pas",
  newMismatch: "Les nouveaux mots de passe ne correspondent pas",
  rules: "3 à 20 caractères pour le nom d'utilisateur (lettres, chiffres, _ et -), au moins 8 pour le mot de passe.",
  wait: "Patientez...",
  language: "Langue",
  chooseNew: "Choisissez un nouveau mot de passe",
  resetBy: "Un administrateur a réinitialisé le mot de passe de <b>{username}</b>. Saisissez le mot de passe temporaire qu'il vous a donné, puis choisissez le vôtre.",
  temporary: "Mot de passe temporaire",
  newPassword: "Nouveau mot de passe (8 caractères minimum)",
  confirmNew: "Confirmer le nouveau mot de passe",
  saving: "Enregistrement...",
  saveContinue: "Enregistrer et continuer",
  signOutInstead: "Se déconnecter plutôt",
} satisfies Translation<typeof en>;
