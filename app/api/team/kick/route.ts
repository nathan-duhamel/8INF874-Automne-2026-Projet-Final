import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { readJson, route, str } from "@/lib/server/http";
import { getTeamForUser, kickMember } from "@/lib/server/teams";

/** Owner-only: removes another member from the team. */
export const POST = route(async (req) => {
  const me = await requireUser();
  const body = await readJson(req);
  const userId = str(body, "userId");
  const name = getTeamForUser(me.id)?.members.find((m) => m.id === userId)?.username ?? userId;
  kickMember(me.id, userId);
  return NextResponse.json({ team: getTeamForUser(me.id) });
});
