import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { archiveFor } from "@/lib/server/e2ee";
import { HttpError, route } from "@/lib/server/http";

export const dynamic = "force-dynamic";

/** The caller's archived content keys and account copies for some messages: `?kind=dm|team&ids=1,2,3`. */
export const GET = route(async (req) => {
  const me = await requireUser();
  const search = new URL(req.url).searchParams;
  const kind = search.get("kind");
  if (kind !== "dm" && kind !== "team") throw new HttpError(400, "Unknown kind");
  const ids = (search.get("ids") ?? "")
    .split(",")
    .map(Number)
    .filter((n) => Number.isSafeInteger(n) && n > 0)
    .slice(0, 200);
  return NextResponse.json(archiveFor(me.id, kind, ids));
});
