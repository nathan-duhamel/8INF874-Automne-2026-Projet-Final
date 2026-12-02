"use client";

import { createContext, Fragment, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import {
  CATALOG,
  LANGUAGE_COOKIE,
  localeOf,
  pickLanguage,
  resolve,
  setCurrentLanguage,
  type Catalog,
  type Language,
  type LanguageChoice,
  type Params,
  type TKey,
} from "./index";

type I18nState = { lang: Language; choice: LanguageChoice; setChoice: (c: LanguageChoice) => void };
const I18nContext = createContext<I18nState | null>(null);

/**
 * Holds the language. The server resolves it first (the cookie, or Accept-Language for
 * "auto") so the first paint is already in the right language; "auto" then follows the browser.
 */
export function I18nProvider({ initialChoice, initialLanguage, children }: { initialChoice: LanguageChoice; initialLanguage: Language; children: ReactNode }) {
  const [choice, setChoiceState] = useState<LanguageChoice>(initialChoice);
  const [auto, setAuto] = useState<Language>(initialLanguage);
  useEffect(() => {
    const sync = () => setAuto(pickLanguage(navigator.languages ?? [navigator.language]));
    sync();
    window.addEventListener("languagechange", sync);
    return () => window.removeEventListener("languagechange", sync);
  }, []);
  const lang = choice === "auto" ? auto : choice;
  setCurrentLanguage(lang);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const setChoice = useCallback((c: LanguageChoice) => {
    setChoiceState(c);
    document.cookie = `${LANGUAGE_COOKIE}=${c}; path=/; max-age=${60 * 60 * 24 * 365 * 2}; samesite=lax`;
  }, []);

  const value = useMemo(() => ({ lang, choice, setChoice }), [lang, choice, setChoice]);
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

/** The language, what the user chose, and a way to change it (Settings). */
export function useLanguage(): I18nState {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error("useLanguage must be used within I18nProvider");
  return ctx;
}

/** Renders `<tag>...</tag>` in a string with the caller's functions; the rest stays text. */
export type RichTags = Record<string, (chunks: ReactNode) => ReactNode>;

// a value's place in rich text, kept apart from the text until the tags are parsed: values (a
// player's answer, a title) never turn into tags, and may be elements themselves
const SLOT = /\u0001(\d+)\u0001/g;

function fillSlots(text: string, slots: ReactNode[], key: number): ReactNode[] {
  const out: ReactNode[] = [];
  let last = 0;
  for (const m of text.matchAll(SLOT)) {
    if (m.index! > last) out.push(text.slice(last, m.index));
    out.push(<Fragment key={`${key}.${m.index}`}>{slots[Number(m[1])]}</Fragment>);
    last = m.index! + m[0].length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function renderRich(text: string, tags: RichTags, slots: ReactNode[]): ReactNode {
  const out: ReactNode[] = [];
  const re = /<(\w+)>([\s\S]*?)<\/\1>/g;
  let last = 0;
  let m: RegExpExecArray | null;
  let i = 0;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(...fillSlots(text.slice(last, m.index), slots, i++));
    const render = tags[m[1]];
    const inner = renderRich(m[2], tags, slots);
    out.push(<Fragment key={i++}>{render ? render(inner) : inner}</Fragment>);
    last = m.index + m[0].length;
  }
  if (last < text.length) out.push(...fillSlots(text.slice(last), slots, i++));
  return out.length === 1 ? out[0] : out;
}

/** Rich text's values: like Params, plus elements (a link, a <code>). */
export type RichParams = Record<string, string | number | boolean | null | undefined | ReactNode>;

export type Translator<K extends string = TKey> = {
  /** The text of a string ID, with `{name}` placeholders filled from `params` (and `count` picking the plural). */
  (key: K, params?: Params): string;
  /** The same for an ID built at run time; a missing one shows as itself. */
  any: (key: string, params?: Params) => string;
  /** Text with `<b>...</b>` style tags rendered by `tags` ({ b: (c) => <b>{c}</b> }). */
  rich: (key: K, params?: RichParams, tags?: RichTags) => ReactNode;
  lang: Language;
  /** For Intl formatting ("fr-FR"). */
  locale: string;
};

export function makeTranslator<K extends string>(catalog: Catalog | Partial<Catalog>, lang: Language): Translator<K> {
  const cat = catalog as Catalog;
  const t = ((key: string, params?: Params) => resolve(cat, lang, key, params)) as unknown as Translator<K>;
  t.any = (key, params) => resolve(cat, lang, key, params);
  t.rich = (key, params = {}, tags = {}) => {
    // numbers stay (plurals, number formatting); everything else waits in a slot
    const slots: ReactNode[] = [];
    const held: Params = {};
    for (const [name, value] of Object.entries(params)) {
      if (typeof value === "number") held[name] = value;
      else {
        held[name] = `\u0001${slots.length}\u0001`;
        slots.push(value as ReactNode);
      }
    }
    return renderRich(resolve(cat, lang, key, held), tags, slots);
  };
  t.lang = lang;
  t.locale = localeOf(lang);
  return t;
}

/** Translates the site's strings: `const t = useT(); t("files.empty")`. Re-renders when the language changes. */
export function useT(): Translator {
  const { lang } = useLanguage();
  return useMemo(() => makeTranslator<TKey>(CATALOG, lang), [lang]);
}
