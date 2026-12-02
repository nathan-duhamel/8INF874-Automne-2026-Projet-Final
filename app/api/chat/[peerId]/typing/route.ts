import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { sendTyping } from "@/lib/server/chat";
import { route } from "@/lib/server/http";
import { rateLimit } from "@/lib/server/rate-limit";

type Ctx = { params: Promise<{ peerId: string }> };

export const POST = route<Ctx>(async (_req, { params }) => {
  const me = await requireUser();
  rateLimit(`typing:${me.id}`, 30, 10_000);
  const { peerId } = await params;
  sendTyping(me.id, peerId);
  return NextResponse.json({ ok: true });
});
