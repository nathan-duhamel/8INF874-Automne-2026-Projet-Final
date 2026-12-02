import type { MessagePayload } from "@/lib/e2ee/content";
import { mmss } from "../voice";
import type { MessageState } from "./engine";
import { translate } from "@/lib/i18n";

/** One line describing a message's content, for the inbox and notifications. */
export function payloadPreview(p: MessagePayload): string {
  const text = p.text?.trim().replace(/\s+/g, " ");
  if (text) return text;
  const atts = p.attachments ?? [];
  if (!atts.length) return "";
  const a = atts[0];
  const more = atts.length > 1 ? ` +${atts.length - 1}` : "";
  switch (a.kind) {
    case "voice":
      return a.duration ? translate("messages.preview.voiceLength", { length: mmss(a.duration) }) : translate("messages.preview.voice");
    case "image":
      return atts.every((x) => x.kind === "image") && atts.length > 1 ? translate("messages.preview.photos", { count: atts.length }) : `${translate("messages.preview.photo")}${more}`;
    case "video":
      return `${translate("messages.preview.video")}${more}`;
    case "audio":
      return `${a.name}${more}`;
    default:
      return `${a.name}${more}`;
  }
}

/** An icon to go with the preview (Material Symbols), if the message is mostly an attachment. */
export function payloadIcon(p: MessagePayload): string | null {
  if (p.text?.trim()) return null;
  const k = p.attachments?.[0]?.kind;
  return k === "voice" ? "mic" : k === "image" ? "photo_camera" : k === "video" ? "videocam" : k === "audio" ? "music_note" : k ? "attach_file" : null;
}

export function statePreview(state: MessageState | null, legacyBody: string): string {
  if (!state) return legacyBody;
  if (state.status === "ok") return payloadPreview(state.payload);
  if (state.status === "pending") return translate("messages.preview.encrypted");
  if (state.status === "deleted") return translate("messages.preview.deleted");
  return translate("messages.preview.unreadable");
}
