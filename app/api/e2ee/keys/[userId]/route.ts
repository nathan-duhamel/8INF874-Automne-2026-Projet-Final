import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { identityOf, isDeviceId, keyDirectory } from "@/lib/server/e2ee";
import { HttpError, route } from "@/lib/server/http";
import { rateLimit } from "@/lib/server/rate-limit";

export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ userId: string }> };

/**
 * The key directory. `?identity=1`: only the user's public identity. Otherwise
 * prekey bundles for their devices (`?devices=a,b` for some of them), each with a
 * one-time prekey that is deleted as it's handed out, hence the rate limit.
 */
export const GET = route<Ctx>(async (req, { params }) => {
  const me = await requireUser();
  const { userId } = await params;
  const search = new URL(req.url).searchParams;
  if (search.get("identity") === "1") {
    rateLimit(`e2ee-identity:${me.id}`, 300, 60_000);
    const identity = identityOf(userId);
    if (!identity) throw new HttpError(404, "That user hasn't set up encryption");
    return NextResponse.json({ identity });
  }
  rateLimit(`e2ee-keys:${me.id}`, 60, 60_000);
  const only = search.get("devices")?.split(",").filter(isDeviceId);
  const entry = keyDirectory(userId, only);
  if (!entry) throw new HttpError(404, "That user hasn't set up encryption");
  return NextResponse.json(entry);
});
