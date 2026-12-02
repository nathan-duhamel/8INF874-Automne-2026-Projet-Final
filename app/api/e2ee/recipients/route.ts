import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { recipientsFor } from "@/lib/server/e2ee";
import { route } from "@/lib/server/http";

export const dynamic = "force-dynamic";

/** The devices a new message has to be encrypted for: `?peer=<userId>` or `?team=1`. */
export const GET = route(async (req) => {
  const me = await requireUser();
  const peer = new URL(req.url).searchParams.get("peer");
  return NextResponse.json(recipientsFor(me, peer ? { peerId: peer } : { team: true }));
});
