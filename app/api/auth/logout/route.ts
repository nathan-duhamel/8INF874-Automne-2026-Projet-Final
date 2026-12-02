import { NextResponse } from "next/server";
import { currentSessionKey, endAllSessions, endSession, getCurrentUser } from "@/lib/server/auth";
import { readJson, route } from "@/lib/server/http";
import { closeSession, disconnectUser } from "@/lib/server/realtime";

/** Signs out this browser, or with `{ all: true }` every device the account is signed in on. */
export const POST = route(async (req) => {
  const body = await readJson(req).catch(() => ({}) as Record<string, unknown>);
  const user = await getCurrentUser();
  if (user && body.all === true) {
    await endAllSessions(user.id);
    disconnectUser(user.id);
  }
  const key = await currentSessionKey();
  await endSession();
  if (key) closeSession(key);
  return NextResponse.json({ ok: true });
});
