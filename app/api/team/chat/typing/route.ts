import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { route } from "@/lib/server/http";
import { rateLimit } from "@/lib/server/rate-limit";
import { teamTyping } from "@/lib/server/team-chat";

export const POST = route(async () => {
  const me = await requireUser();
  rateLimit(`typing:${me.id}`, 30, 10_000);
  teamTyping(me);
  return NextResponse.json({ ok: true });
});
