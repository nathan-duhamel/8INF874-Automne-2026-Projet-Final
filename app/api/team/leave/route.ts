import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { route } from "@/lib/server/http";
import { leaveTeam } from "@/lib/server/teams";

export const POST = route(async () => {
  const me = await requireUser();
  leaveTeam(me.id);
  return NextResponse.json({ team: null });
});
