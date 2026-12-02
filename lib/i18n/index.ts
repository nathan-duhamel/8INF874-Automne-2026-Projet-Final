// The messenger's strings, all languages, and a translator for code outside React (helpers such
// as timeAgo). Components use useT() from ./react instead, which re-renders them when the language
// changes.
import { DEFAULT_LANGUAGE, localeOf, resolve, type Catalog, type KeysOf, type Language, type Params } from "./core.ts";
import en from "./en/index.ts";
import fr from "./fr/index.ts";

export * from "./core.ts";

export const CATALOG = { en, fr } as unknown as Catalog;

/** A string ID of the site's strings. */
export type TKey = KeysOf<typeof en>;

// The language helpers translate into. The provider sets it as it renders, so on the client it's
// always the user's; on the server it's the request being rendered.
let current: Language = DEFAULT_LANGUAGE;
export const setCurrentLanguage = (lang: Language) => {
  current = lang;
};
export const currentLanguage = () => current;
export const currentLocale = () => localeOf(current);

/** Translates outside React, into the current language. In components, use useT(). */
export function translate(key: TKey, params?: Params): string {
  return resolve(CATALOG, current, key, params);
}
/** The same for an ID built at run time (it shows as itself if it doesn't exist). */
export function translateAny(key: string, params?: Params): string {
  return resolve(CATALOG, current, key, params);
}
