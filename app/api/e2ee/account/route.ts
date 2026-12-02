import { NextResponse } from "next/server";
import { requireUser, verifyUserPassword } from "@/lib/server/auth";
import { getAccount, setKeyBackup, setupAccount } from "@/lib/server/e2ee";
import { HttpError, readJson, route, str } from "@/lib/server/http";
import { rateLimit } from "@/lib/server/rate-limit";

export const dynamic = "force-dynamic";

/** The caller's own encryption account: public identity plus their encrypted keys (null before setup). */
export const GET = route(async () => {
  const me = await requireUser();
  return NextResponse.json({ account: getAccount(me.id) });
});

/**
 * Sets up encryption (first time), or replaces the identity (`reset`, which loses
 * history). Needs the password: someone with only a session cookie can't replace
 * the account's keys.
 */
export const POST = route(async (req) => {
  const me = await requireUser();
  rateLimit(`e2ee-account:${me.id}`, 10, 10 * 60_000);
  const body = await readJson(req);
  if (!(await verifyUserPassword(me.id, str(body, "password")))) throw new HttpError(403, "Wrong password");
  const reset = body.reset === true;
  await setupAccount(me.id, { identity: body.identity, keyBackup: body.keyBackup, identityBackup: body.identityBackup }, reset);
  return NextResponse.json({ account: getAccount(me.id) }, { status: 201 });
});

/**
 * Re-wraps the master key under the current password. Used after an administrator
 * reset: the keys were still wrapped under the old password, which the user typed
 * in once more to recover them.
 */
export const PATCH = route(async (req) => {
  const me = await requireUser();
  rateLimit(`e2ee-account:${me.id}`, 10, 10 * 60_000);
  const body = await readJson(req);
  if (!(await verifyUserPassword(me.id, str(body, "password")))) throw new HttpError(403, "Wrong password");
  if (!getAccount(me.id)) throw new HttpError(409, "Set up encryption first", "NO_ACCOUNT");
  setKeyBackup(me.id, body.keyBackup);
  return NextResponse.json({ ok: true });
});
