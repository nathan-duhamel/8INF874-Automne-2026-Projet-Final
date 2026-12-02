import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { markRead } from "@/lib/server/chat";
import { HttpError, readJson, route } from "@/lib/server/http";

type Ctx = { params: Promise<{ peerId: string }> };

export const POST = route<Ctx>(async (req, { params }) => {
  const me = await requireUser();
  const { peerId } = await params;
  const { lastId } = await readJson(req);
  if (typeof lastId !== "number" || !Number.isSafeInteger(lastId)) {
    throw new HttpError(400, `"lastId" is required`);
  }
  markRead(me.id, peerId, lastId);
  return NextResponse.json({ ok: true });
});
