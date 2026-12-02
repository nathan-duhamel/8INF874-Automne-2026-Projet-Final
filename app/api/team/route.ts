import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { readJson, route, str } from "@/lib/server/http";
import { createTeam, getTeamForUser } from "@/lib/server/teams";

export const dynamic = "force-dynamic";

export const GET = route(async () => {
  const me = await requireUser();
  return NextResponse.json({ team: getTeamForUser(me.id) });
});

/** Creates a team; the creator becomes its owner. */
export const POST = route(async (req) => {
  const me = await requireUser();
  const body = await readJson(req);
  const team = createTeam(me.id, str(body, "name"));
  return NextResponse.json({ team }, { status: 201 });
});
