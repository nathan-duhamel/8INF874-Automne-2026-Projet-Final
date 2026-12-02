import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { HttpError, readJson, route } from "@/lib/server/http";
import { markTeamRead } from "@/lib/server/team-chat";

export const POST = route(async (req) => {
  const me = await requireUser();
  const { lastId } = await readJson(req);
  if (typeof lastId !== "number" || !Number.isSafeInteger(lastId)) throw new HttpError(400, `"lastId" is required`);
  markTeamRead(me, lastId);
  return NextResponse.json({ ok: true });
});
