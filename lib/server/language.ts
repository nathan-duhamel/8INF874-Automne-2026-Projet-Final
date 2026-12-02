import "server-only";
import { cookies, headers } from "next/headers";
import { acceptLanguages, LANGUAGE_COOKIE, languageOf, pickLanguage, type Language, type LanguageChoice } from "@/lib/i18n/core";

/** The user's language choice (cookie) and the language it means for this request. */
export async function requestLanguage(): Promise<{ choice: LanguageChoice; lang: Language }> {
  const saved = (await cookies()).get(LANGUAGE_COOKIE)?.value;
  const chosen = languageOf(saved);
  if (chosen) return { choice: chosen, lang: chosen };
  return { choice: "auto", lang: pickLanguage(acceptLanguages((await headers()).get("accept-language"))) };
}
