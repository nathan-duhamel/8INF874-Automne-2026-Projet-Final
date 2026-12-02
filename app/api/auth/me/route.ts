import { NextResponse } from "next/server";
import { getCurrentUser } from "@/lib/server/auth";
import { HttpError, route } from "@/lib/server/http";

export const dynamic = "force-dynamic";

/** The session's user, including the must-change-password flag (so it works in either state). */
export const GET = route(async () => {
  const user = await getCurrentUser();
  if (!user) throw new HttpError(401, "Not signed in");
  return NextResponse.json({ user });
});
