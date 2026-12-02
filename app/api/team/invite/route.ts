import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { route } from "@/lib/server/http";
import { regenerateInvite } from "@/lib/server/teams";

/** Owner-only: replaces the invite code, invalidating the old one. */
export const POST = route(async () => {
  const me = await requireUser();
  const team = regenerateInvite(me.id);
  return NextResponse.json({ team });
});
