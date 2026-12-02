import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { readJson, route } from "@/lib/server/http";
import { rateLimit } from "@/lib/server/rate-limit";
import { sendTeamMessage, teamMessages } from "@/lib/server/team-chat";

export const dynamic = "force-dynamic";

function intParam(params: URLSearchParams, key: string): number | undefined {
  const raw = params.get(key);
  if (raw === null) return undefined;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n >= 0 ? n : undefined;
}

/** Latest page of the team chat, an older page (?before=id), or a catch-up (?after=id). */
export const GET = route(async (req) => {
  const me = await requireUser();
  const search = new URL(req.url).searchParams;
  return NextResponse.json(teamMessages(me, { before: intParam(search, "before"), after: intParam(search, "after") }));
});

export const POST = route(async (req) => {
  const me = await requireUser();
  rateLimit(`send:${me.id}`, 20, 10_000); // shared with direct messages
  const body = await readJson(req, 160_000); // encrypted, with an envelope for every member's devices
  return NextResponse.json({ message: sendTeamMessage(me, body) }, { status: 201 });
});
