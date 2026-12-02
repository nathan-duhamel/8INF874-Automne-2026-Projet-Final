import type { Metadata, Viewport } from "next";
import { I18nProvider } from "@/lib/i18n/react";
import { requestLanguage } from "@/lib/server/language";
import "./globals.css";

export const metadata: Metadata = {
  title: "CtrlEsc Messenger",
  description: "An end-to-end encrypted messenger: X3DH, Double Ratchet, encrypted attachments and group chats.",
};

export const viewport: Viewport = {
  themeColor: "#141318",
};

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  const { choice, lang } = await requestLanguage();
  return (
    <html lang={lang} data-theme="dark">
      <head>
        <link rel="preconnect" href="https://fonts.googleapis.com" />
        <link rel="preconnect" href="https://fonts.gstatic.com" crossOrigin="anonymous" />
        {/* text fonts swap in: text shows right away in a fallback font instead of staying invisible */}
        <link
          href="https://fonts.googleapis.com/css2?family=Rubik:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap"
          rel="stylesheet"
        />
        {/* icons must not swap (the fallback would show the glyph names as words) */}
        <link
          href="https://fonts.googleapis.com/css2?family=Material+Symbols+Rounded:opsz,wght,FILL,GRAD@24,400,0..1,0&display=block"
          rel="stylesheet"
        />
      </head>
      <body>
        <I18nProvider initialChoice={choice} initialLanguage={lang}>
          {children}
        </I18nProvider>
      </body>
    </html>
  );
}
