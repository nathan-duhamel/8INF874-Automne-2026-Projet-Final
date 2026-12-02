// Translations: the core, without React (so plain helpers and tests can use it too).
//
// Strings are defined by ID in lib/i18n/en/ (the source of truth, one file per area) and
// translated in lib/i18n/<language>/ with the same shape. A translation may leave strings out:
// a missing one falls back to English, and an ID that doesn't exist at all shows as itself, so a
// typo or a forgotten string is visible instead of blank.
//
// A string is either text or, when it depends on a number, one text per plural form:
//
//   saved: "Saved {when}",                                   t("files.saved", { when })
//   items: { one: "{count} item", other: "{count} items" },  t("files.items", { count: 3 })
//
// `{name}` placeholders are filled from the params. In rich text (see react.tsx), `<b>...</b>`
// style tags are rendered by functions the caller passes.

export const LANGUAGES = [
  { id: "en", name: "English", locale: "en-GB" },
  { id: "fr", name: "Français", locale: "fr-FR" },
] as const;

export type Language = (typeof LANGUAGES)[number]["id"];
/** What the user chose: a language, or "auto" (the browser's). */
export type LanguageChoice = Language | "auto";
export const DEFAULT_LANGUAGE: Language = "en";
/** The cookie that remembers the choice (so the server renders in it, with no flash of English). */
export const LANGUAGE_COOKIE = "ctrlesc-lang";

export type Plural = { zero?: string; one: string; two?: string; few?: string; many?: string; other: string };
export type Leaf = string | Plural;
export type StringTable = { [key: string]: Leaf | StringTable };

/** A translation: the English table's shape, any part of it may be left out. */
export type Translation<T> = { [K in keyof T]?: T[K] extends Plural ? Partial<Plural> | string : T[K] extends string ? string : Translation<T[K]> };

/** Every string ID of a table, "files.items" style. */
export type KeysOf<T, P extends string = ""> = {
  [K in keyof T & string]: T[K] extends string | Plural ? `${P}${K}` : KeysOf<T[K], `${P}${K}.`>;
}[keyof T & string];

export type Params = Record<string, string | number | boolean | null | undefined>;

const isPlural = (v: unknown): v is Partial<Plural> => typeof v === "object" && v !== null && "other" in v;

export function languageOf(id: string | null | undefined): Language | null {
  return LANGUAGES.find((l) => l.id === id)?.id ?? null;
}

/** The best language for a list of preferences (navigator.languages, Accept-Language). */
export function pickLanguage(preferred: readonly string[]): Language {
  for (const p of preferred) {
    const id = languageOf(p.toLowerCase().split(/[-_;]/)[0].trim());
    if (id) return id;
  }
  return DEFAULT_LANGUAGE;
}

/** Parses an Accept-Language header into language tags, best first. */
export function acceptLanguages(header: string | null | undefined): string[] {
  return (header ?? "")
    .split(",")
    .map((part) => {
      const [tag, q] = part.trim().split(";q=");
      return { tag: tag.trim(), q: q ? Number(q) || 0 : 1 };
    })
    .filter((x) => x.tag)
    .sort((a, b) => b.q - a.q)
    .map((x) => x.tag);
}

export const localeOf = (lang: Language) => LANGUAGES.find((l) => l.id === lang)!.locale;

function lookup(table: StringTable | undefined, key: string): Leaf | Partial<Plural> | undefined {
  let node: unknown = table;
  for (const part of key.split(".")) {
    if (typeof node !== "object" || node === null || isPlural(node)) return undefined;
    node = (node as StringTable)[part];
  }
  return typeof node === "string" || isPlural(node) ? (node as Leaf) : undefined;
}

const pluralRules = new Map<string, Intl.PluralRules>();
function pluralForm(lang: Language, count: number): keyof Plural {
  let rules = pluralRules.get(lang);
  if (!rules) pluralRules.set(lang, (rules = new Intl.PluralRules(localeOf(lang))));
  return rules.select(count) as keyof Plural;
}

const numberFormats = new Map<string, Intl.NumberFormat>();
function formatNumber(lang: Language, n: number): string {
  let format = numberFormats.get(lang);
  if (!format) numberFormats.set(lang, (format = new Intl.NumberFormat(localeOf(lang))));
  return format.format(n);
}

/** Fills `{name}` placeholders (unknown ones are left as they are). Numbers are formatted for the language. */
export function interpolate(text: string, params: Params | undefined, lang: Language): string {
  if (!params) return text;
  return text.replace(/\{(\w+)\}/g, (whole, name: string) => {
    const v = params[name];
    if (v === undefined || v === null) return whole;
    return typeof v === "number" ? formatNumber(lang, v) : String(v);
  });
}

export type Catalog = Record<Language, StringTable>;

/** The text of `key` in `lang`: falls back to English, then to the key itself. */
export function resolve(catalog: Catalog, lang: Language, key: string, params?: Params): string {
  const own = lookup(catalog[lang], key);
  const english = lang === DEFAULT_LANGUAGE ? own : lookup(catalog[DEFAULT_LANGUAGE], key);
  const found = own ?? english;
  if (found === undefined) return key;
  if (typeof found === "string") return interpolate(found, params, lang);
  const count = Number(params?.count ?? 0);
  // a form missing from the translation comes from its "other" (or from English)
  const forms = { ...(typeof english === "object" ? english : {}), ...found };
  // "zero" is optional: an explicit text for none ("No items"), else the language's own rule
  const text = (count === 0 ? forms.zero : undefined) ?? forms[pluralForm(lang, count)] ?? forms.other ?? key;
  return interpolate(text, params, lang);
}
