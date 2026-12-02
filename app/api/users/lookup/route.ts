import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { findUser } from "@/lib/server/chat";
import { HttpError, route } from "@/lib/server/http";
import { rateLimit } from "@/lib/server/rate-limit";

export const dynamic = "force-dynamic";

export const GET = route(async (req) => {
  const me = await requireUser();
  rateLimit(`lookup:${me.id}`, 60, 60_000);
  const q = new URL(req.url).searchParams.get("q") ?? "";
  const user = findUser(q);
  if (!user) throw new HttpError(404, "No user with that ID or username");
  return NextResponse.json({ user });
});
