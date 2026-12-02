import ui from "./ui.module.css";
import { useT } from "@/lib/i18n/react";

/**
 * Something is on its way: a spinner and what's loading. `inline` sits in a row (a button, a
 * list header); otherwise it sits where the content will be, like an empty state.
 */
export default function Loading({
  label,
  inline = false,
  fill = false,
  className = "",
}: {
  label?: string;
  inline?: boolean;
  /** Takes the whole window (an app that can't show anything yet). */
  fill?: boolean;
  className?: string;
}) {
  const t = useT();
  label ??= t("common.loading");
  return (
    <div className={`${inline ? ui.loadingInline : ui.loading} ${fill ? ui.loadingFill : ""} ${className}`} role="status" aria-live="polite">
      <span className={ui.spinner} aria-hidden />
      {label && <span>{label}</span>}
    </div>
  );
}

/** Just the spinner, for inside a button or next to a title. */
export function Spinner({ className = "" }: { className?: string }) {
  const t = useT();
  return <span className={`${ui.spinner} ${className}`} role="status" aria-label={t("common.loading")} />;
}
