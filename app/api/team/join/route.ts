import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { readJson, route, str } from "@/lib/server/http";
import { rateLimit } from "@/lib/server/rate-limit";
import { joinTeam } from "@/lib/server/teams";

export const POST = route(async (req) => {
  const me = await requireUser();
  rateLimit(`join:${me.id}`, 10, 60_000); // keeps invite codes from being brute-forced
  const body = await readJson(req);
  const team = joinTeam(me.id, str(body, "code"));
  return NextResponse.json({ team });
});
