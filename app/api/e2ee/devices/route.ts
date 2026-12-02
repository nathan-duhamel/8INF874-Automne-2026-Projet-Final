import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { listDevices, registerDevice } from "@/lib/server/e2ee";
import { readJson, route } from "@/lib/server/http";
import { rateLimit } from "@/lib/server/rate-limit";

export const dynamic = "force-dynamic";

export const GET = route(async () => {
  const me = await requireUser();
  return NextResponse.json({ devices: listDevices(me.id) });
});

/** Registers this browser as one of the caller's devices: its signed prekey and a batch of one-time prekeys. */
export const POST = route(async (req) => {
  const me = await requireUser();
  rateLimit(`e2ee-device:${me.id}`, 10, 10 * 60_000);
  const body = await readJson(req, 64_000);
  const device = await registerDevice(me.id, body);
  return NextResponse.json({ device }, { status: 201 });
});
