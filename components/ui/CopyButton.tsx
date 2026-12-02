"use client";

import { useEffect, useState } from "react";
import ui from "./ui.module.css";
import { useT } from "@/lib/i18n/react";

export default function CopyButton({ text, label }: { text: string; label?: string }) {
  const t = useT();
  label ??= t("common.copy");
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const t = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(t);
  }, [copied]);

  return (
    <button
      type="button"
      className={ui.iconBtn}
      title={copied ? t("common.copied") : label}
      aria-label={label}
      onClick={() => navigator.clipboard?.writeText(text).then(() => setCopied(true), () => {})}
    >
      <span className="material-symbols-rounded">{copied ? "check" : "content_copy"}</span>
    </button>
  );
}
