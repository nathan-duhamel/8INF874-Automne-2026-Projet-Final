import { currentLocale, translate } from "@/lib/i18n";

const DAY = 24 * 60 * 60 * 1000;

// ---------- clock format (12/24 h) ----------

export type TimeFormat = "auto" | "12h" | "24h";

// "auto" follows the locale; setTimeFormat lets a settings screen force 12 or 24 hours.
let timeFormat: TimeFormat = "auto";

export function setTimeFormat(f: TimeFormat) {
  timeFormat = f;
}

/** Hour/minute options for the current setting. h23 rather than hour12:false,
 *  which renders midnight as "24:05" in some locales. */
function timeOptions(): Intl.DateTimeFormatOptions {
  if (timeFormat === "12h") return { hour: "numeric", minute: "2-digit", hourCycle: "h12" };
  if (timeFormat === "24h") return { hour: "2-digit", minute: "2-digit", hourCycle: "h23" };
  return { hour: "2-digit", minute: "2-digit" };
}

/** Whether times currently render in 24-hour form (resolving "auto" via the locale). */
export function uses24h(f: TimeFormat = timeFormat): boolean {
  if (f !== "auto") return f === "24h";
  const cycle = new Intl.DateTimeFormat(currentLocale(), { hour: "numeric" }).resolvedOptions().hourCycle;
  return cycle === "h23" || cycle === "h24";
}

/** "14:05" or "2:05 PM", per the user's setting. */
export function clockTime(ts: number | Date): string {
  return new Date(ts).toLocaleTimeString(currentLocale(), timeOptions());
}

/** Full date and time, for tooltips: "17 Oct 2026, 14:05". */
export function dateTime(ts: number | Date): string {
  return new Date(ts).toLocaleString(currentLocale(), { day: "numeric", month: "short", year: "numeric", ...timeOptions() });
}

function startOfDay(d: Date) {
  return new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
}

/** Compact timestamp for lists: "14:05", "Tue", "3 Oct". */
export function shortTime(ts: number): string {
  const d = new Date(ts);
  const today = startOfDay(new Date());
  if (ts >= today) return clockTime(d);
  if (ts >= today - 6 * DAY) return d.toLocaleDateString(currentLocale(), { weekday: "short" });
  return d.toLocaleDateString(currentLocale(), { day: "numeric", month: "short" });
}


/** Day separator label in a chat: "Today", "Yesterday", "Monday 3 October". */
export function dayLabel(ts: number): string {
  const today = startOfDay(new Date());
  const day = startOfDay(new Date(ts));
  if (day === today) return translate("time.today");
  if (day === today - DAY) return translate("time.yesterday");
  return new Date(ts).toLocaleDateString(currentLocale(), { weekday: "long", day: "numeric", month: "long" });
}

export function sameDay(a: number, b: number): boolean {
  return startOfDay(new Date(a)) === startOfDay(new Date(b));
}

/** "just now", "5 min ago", "3 h ago", "2 days ago", then a date. */
export function timeAgo(ts: number): string {
  const s = Math.round((Date.now() - ts) / 1000);
  if (s < 45) return translate("time.justNow");
  if (s < 3600) return translate("time.minutesAgo", { count: Math.round(s / 60) });
  if (s < 86_400) return translate("time.hoursAgo", { count: Math.round(s / 3600) });
  if (s < 7 * 86_400) return translate("time.daysAgo", { count: Math.round(s / 86_400) });
  return new Date(ts).toLocaleDateString(currentLocale(), { day: "numeric", month: "short", year: "numeric" });
}

/** 1,284 / 12.9K / 4.2M */
export function compact(n: number): string {
  return new Intl.NumberFormat(currentLocale(), { notation: n >= 10_000 ? "compact" : "standard", maximumFractionDigits: 1 }).format(n);
}

export function duration(sec: number): string {
  const d = Math.floor(sec / 86_400);
  const h = Math.floor((sec % 86_400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return d ? translate("time.durationDays", { d, h }) : h ? translate("time.durationHours", { h, m }) : translate("time.durationMinutes", { m, s: sec % 60 });
}

/** A byte count for people: "512 B", "3.4 KB", "12.0 MB". */
export function fileSize(bytes: number): string {
  const num = (n: number, digits: number) => new Intl.NumberFormat(currentLocale(), { minimumFractionDigits: digits, maximumFractionDigits: digits }).format(n);
  if (bytes < 1024) return translate("size.bytes", { n: bytes });
  if (bytes < 1024 * 1024) return translate("size.kb", { n: num(bytes / 1024, bytes < 10 * 1024 ? 1 : 0) });
  return translate("size.mb", { n: num(bytes / 1024 / 1024, 1) });
}

/** "Ana, Bo and Cy" in the user's language. */
export function listOf(items: string[]): string {
  return new Intl.ListFormat(currentLocale(), { type: "conjunction" }).format(items);
}
