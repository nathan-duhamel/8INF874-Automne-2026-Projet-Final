import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { acknowledge, inbox } from "@/lib/server/e2ee";
import { readJson, route, str } from "@/lib/server/http";
import { rateLimit } from "@/lib/server/rate-limit";

export const dynamic = "force-dynamic";

/** Envelopes waiting for one of the caller's devices (`?device=<id>`). */
export const GET = route(async (req) => {
  const me = await requireUser();
  rateLimit(`e2ee-inbox:${me.id}`, 240, 60_000);
  const device = new URL(req.url).searchParams.get("device") ?? "";
  return NextResponse.json(inbox(me.id, device));
});

/** The device opened these envelopes: keep the archive copies, delete the envelopes. */
export const POST = route(async (req) => {
  const me = await requireUser();
  const body = await readJson(req, 200_000);
  acknowledge(me, str(body, "device"), body);
  return NextResponse.json({ ok: true });
});
