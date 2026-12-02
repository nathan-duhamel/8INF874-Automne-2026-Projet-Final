// The server answers in English (lib/server, app/api: its messages are written there, next to
// the checks). The client shows them in the user's language when lib/i18n/<lang>/server.ts has
// them: each English entry there is the server's wording, {name} standing for a part that varies.

import { CATALOG, currentLanguage, resolve, type Params } from "./index.ts";
import en from "./en/server.ts";

const patterns = Object.entries(en).map(([key, template]) => {
  const names: string[] = [];
  const source = template
    .split(/(\{\w+\})/)
    .map((part) => {
      const m = /^\{(\w+)\}$/.exec(part);
      if (!m) return part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      // the same name twice ("{size}x{size}") must be the same text
      if (names.includes(m[1])) return `\\k<${m[1]}>`;
      names.push(m[1]);
      return `(?<${m[1]}>.+?)`;
    })
    .join("");
  return { key: `server.${key}`, re: new RegExp(`^${source}$`) };
});

/** A server message in the current language (itself when it's not one we know). */
export function serverMessage(message: string): string {
  for (const { key, re } of patterns) {
    const m = re.exec(message);
    if (m) return resolve(CATALOG, currentLanguage(), key, { ...m.groups } as Params);
  }
  return message;
}
