import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { removeDevice, updateDevice } from "@/lib/server/e2ee";
import { HttpError, readJson, route } from "@/lib/server/http";
import { rateLimit } from "@/lib/server/rate-limit";

export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ deviceId: string }> };

/** A new signed prekey and/or more one-time prekeys for one of the caller's devices. */
export const PATCH = route<Ctx>(async (req, { params }) => {
  const me = await requireUser();
  rateLimit(`e2ee-prekeys:${me.id}`, 30, 10 * 60_000);
  const { deviceId } = await params;
  await updateDevice(me.id, deviceId, await readJson(req, 64_000));
  return NextResponse.json({ ok: true });
});

/** Removes a device: it gets no more messages, and has to set up again to come back. */
export const DELETE = route<Ctx>(async (_req, { params }) => {
  const me = await requireUser();
  const { deviceId } = await params;
  if (!removeDevice(me.id, deviceId)) throw new HttpError(404, "No such device");
  return NextResponse.json({ ok: true });
});
