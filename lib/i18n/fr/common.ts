import type en from "../en/common";
import type { Translation } from "../core";

export default {
  time: {
    today: "Aujourd'hui",
    yesterday: "Hier",
    justNow: "à l'instant",
    minutesAgo: "il y a {count} min",
    hoursAgo: "il y a {count} h",
    daysAgo: { one: "il y a {count} jour", other: "il y a {count} jours" },
    durationDays: "{d} j {h} h",
    durationHours: "{h} h {m} min",
    durationMinutes: "{m} min {s} s",
  },
  size: {
    bytes: "{n} o",
    kb: "{n} Ko",
    mb: "{n} Mo",
  },
  common: {
    loading: "Chargement...",
    cancel: "Annuler",
    save: "Enregistrer",
    ok: "OK",
    copy: "Copier",
    copied: "Copié",
    working: "En cours...",
  },
} satisfies Translation<typeof en>;
