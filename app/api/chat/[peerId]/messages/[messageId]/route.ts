import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { deleteMessage } from "@/lib/server/chat";
import { HttpError, route } from "@/lib/server/http";
import { rateLimit } from "@/lib/server/rate-limit";

type Ctx = { params: Promise<{ peerId: string; messageId: string }> };

export const dynamic = "force-dynamic";

/** Deletes one of your own messages for both of you (its content and files are erased). */
export const DELETE = route<Ctx>(async (_req, { params }) => {
  const me = await requireUser();
  rateLimit(`delete:${me.id}`, 60, 60_000);
  const { peerId, messageId } = await params;
  const id = Number(messageId);
  if (!Number.isSafeInteger(id) || id <= 0) throw new HttpError(400, "Invalid message ID");
  return NextResponse.json({ message: deleteMessage(me.id, peerId, id) });
});
