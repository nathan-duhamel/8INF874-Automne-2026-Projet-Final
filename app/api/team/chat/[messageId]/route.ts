import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { HttpError, route } from "@/lib/server/http";
import { rateLimit } from "@/lib/server/rate-limit";
import { deleteTeamMessage } from "@/lib/server/team-chat";

type Ctx = { params: Promise<{ messageId: string }> };

export const dynamic = "force-dynamic";

/** Deletes one of your own team messages for the whole team (its content and files are erased). */
export const DELETE = route<Ctx>(async (_req, { params }) => {
  const me = await requireUser();
  rateLimit(`delete:${me.id}`, 60, 60_000);
  const id = Number((await params).messageId);
  if (!Number.isSafeInteger(id) || id <= 0) throw new HttpError(400, "Invalid message ID");
  return NextResponse.json({ message: deleteTeamMessage(me, id) });
});
