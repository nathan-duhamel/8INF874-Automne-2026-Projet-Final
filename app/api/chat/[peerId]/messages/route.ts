import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { getMessages, sendMessage } from "@/lib/server/chat";
import { readJson, route } from "@/lib/server/http";
import { rateLimit } from "@/lib/server/rate-limit";

type Ctx = { params: Promise<{ peerId: string }> };

export const dynamic = "force-dynamic";

function intParam(params: URLSearchParams, key: string): number | undefined {
  const raw = params.get(key);
  if (raw === null) return undefined;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n >= 0 ? n : undefined;
}

/** Latest page of the conversation, an older page (?before=id), or a catch-up (?after=id). */
export const GET = route<Ctx>(async (req, { params }) => {
  const me = await requireUser();
  const { peerId } = await params;
  const search = new URL(req.url).searchParams;
  return NextResponse.json(
    getMessages(me.id, peerId, { before: intParam(search, "before"), after: intParam(search, "after") })
  );
});

export const POST = route<Ctx>(async (req, { params }) => {
  const me = await requireUser();
  rateLimit(`send:${me.id}`, 20, 10_000);
  const { peerId } = await params;
  // end-to-end encrypted: ciphertext plus one envelope per recipient device (see lib/server/e2ee.ts)
  const body = await readJson(req, 160_000);
  return NextResponse.json({ message: sendMessage(me, peerId, body) }, { status: 201 });
});
