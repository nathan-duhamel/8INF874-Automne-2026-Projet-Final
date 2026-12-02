import { NextResponse } from "next/server";
import { endAllSessions, requireUser, setPassword, verifyUserPassword } from "@/lib/server/auth";
import { getAccount, setKeyBackup } from "@/lib/server/e2ee";
import { HttpError, readJson, route, str } from "@/lib/server/http";
import { rateLimit } from "@/lib/server/rate-limit";
import { publish } from "@/lib/server/realtime";

/** Changes the signed-in user's password and signs out their other devices. Also how a forced change is done. */
export const POST = route(async (req) => {
  const me = await requireUser({ allowPasswordChange: true });
  rateLimit(`password:${me.id}`, 5, 5 * 60_000);
  const body = await readJson(req);
  const current = str(body, "current");
  const next = str(body, "next");
  if (!(await verifyUserPassword(me.id, current))) throw new HttpError(403, "Current password is incorrect");
  if (next === current) throw new HttpError(400, "Pick a password different from the current one");
  // the encryption master key, re-wrapped by the browser under the new password (same key: history stays readable)
  if (body.keyBackup !== undefined && getAccount(me.id)) setKeyBackup(me.id, body.keyBackup);
  await setPassword(me.id, next);
  await endAllSessions(me.id, { keepCurrent: true });
  publish(me.id, "session", { reason: "updated" });
  return NextResponse.json({ ok: true });
});
