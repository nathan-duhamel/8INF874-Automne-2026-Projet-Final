"use client";

import ui from "./ui.module.css";

// A handful of the design system's container colors, picked per user so the
// same person always gets the same avatar.
const PALETTE: [string, string][] = [
  ["var(--primary-container)", "var(--on-primary-container)"],
  ["var(--tertiary-container)", "var(--on-tertiary-container)"],
  ["var(--secondary-container)", "var(--on-secondary-container)"],
  ["color-mix(in srgb, var(--success) 30%, var(--surface))", "var(--success)"],
  ["color-mix(in srgb, var(--warning) 28%, var(--surface))", "var(--warning)"],
];

function hash(s: string): number {
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0;
  return Math.abs(h);
}

export default function Avatar({
  id,
  name,
  online,
  small,
}: {
  id: string;
  name: string;
  /** undefined hides the presence dot */
  online?: boolean;
  small?: boolean;
}) {
  const [bg, fg] = PALETTE[hash(id) % PALETTE.length];
  return (
    <span className={`${ui.avatar} ${small ? ui.avatarSm : ""}`} style={{ background: bg, color: fg }} aria-hidden>
      {name.slice(0, 1)}
      {online !== undefined && <span className={`${ui.presence} ${online ? ui.online : ""}`} />}
    </span>
  );
}
