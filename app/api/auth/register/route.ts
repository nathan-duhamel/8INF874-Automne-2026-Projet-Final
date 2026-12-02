import { NextResponse } from "next/server";
import { createUser, loadSessionUser, startSession } from "@/lib/server/auth";
import { clientIp, readJson, route, str } from "@/lib/server/http";
import { rateLimit } from "@/lib/server/rate-limit";

export const POST = route(async (req) => {
  // generous per-IP: a whole venue can share one connection
  rateLimit("register:all", 300, 10 * 60_000);
  rateLimit(`register:${clientIp(req)}`, 60, 10 * 60_000);
  const body = await readJson(req);
  const userId = await createUser(str(body, "username").trim(), str(body, "password"));
  await startSession(userId);
  const user = loadSessionUser(userId);
  return NextResponse.json({ user }, { status: 201 });
});
