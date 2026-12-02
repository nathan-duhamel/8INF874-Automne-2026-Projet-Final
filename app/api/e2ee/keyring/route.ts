import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { setKeyring } from "@/lib/server/e2ee";
import { readJson, route } from "@/lib/server/http";
import { rateLimit } from "@/lib/server/rate-limit";

export const dynamic = "force-dynamic";

/** Saves the caller's sealed keyring (pinned and verified contact identities). */
export const PUT = route(async (req) => {
  const me = await requireUser();
  rateLimit(`e2ee-keyring:${me.id}`, 60, 60_000);
  const body = await readJson(req, 100_000);
  return NextResponse.json({ version: setKeyring(me.id, body.keyring, body.version) });
});
