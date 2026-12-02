import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { db } from "@/lib/server/db";
import { HttpError, readUpload, route } from "@/lib/server/http";
import { ATTACHMENT_MAX_BYTES, conversationKey, storeAttachment } from "@/lib/server/media";
import { rateLimit } from "@/lib/server/rate-limit";

export const dynamic = "force-dynamic";

/**
 * Uploads a chat attachment, already encrypted in the browser: `?peer=<userId>` for
 * a direct conversation, `?team=1` for the team chat. The bytes are opaque here;
 * only the conversation's members can download them, and only they have the key.
 */
export const POST = route(async (req) => {
  const me = await requireUser();
  rateLimit(`attachment:${me.id}`, 40, 60_000);
  const search = new URL(req.url).searchParams;
  const peer = search.get("peer");
  let scope: { access: "conversation" | "team"; scopeId: string };
  if (peer) {
    if (peer === me.id || !db().prepare("SELECT 1 FROM users WHERE id = ?").get(peer)) throw new HttpError(404, "No user with that ID");
    scope = { access: "conversation", scopeId: conversationKey(me.id, peer) };
  } else if (search.get("team") === "1") {
    if (!me.teamId) throw new HttpError(409, "You're not on a team");
    scope = { access: "team", scopeId: me.teamId };
  } else {
    throw new HttpError(400, "Say which conversation this is for");
  }
  const { data } = await readUpload(req, ["application/octet-stream"], ATTACHMENT_MAX_BYTES);
  const media = storeAttachment(me.id, scope, data);
  return NextResponse.json({ mediaId: media.id }, { status: 201 });
});
