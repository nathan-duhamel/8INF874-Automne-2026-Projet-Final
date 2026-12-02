import { NextResponse } from "next/server";
import { checkLogin, loadSessionUser, startSession } from "@/lib/server/auth";
import { clientIp, HttpError, readJson, route, str } from "@/lib/server/http";
import { rateLimit } from "@/lib/server/rate-limit";

export const POST = route(async (req) => {
  const body = await readJson(req);
  const username = str(body, "username").trim();
  const ip = clientIp(req);
  const who = username.toLowerCase().slice(0, 40);
  // Layered, so a forged IP (see clientIp) doesn't remove the limit:
  rateLimit("login:all", 1000, 5 * 60_000); // the whole site
  rateLimit(`login-ip:${ip}`, 100, 5 * 60_000); // one network
  rateLimit(`login-user-ip:${who}:${ip}`, 8, 5 * 60_000); // guessing one account from one place
  // one account from anywhere: looser, so an attacker can't lock someone out with a few tries
  rateLimit(`login-user:${who}`, 30, 15 * 60_000);

  const userId = await checkLogin(username, str(body, "password"));
  if (!userId) throw new HttpError(401, "Wrong username or password");
  await startSession(userId);
  return NextResponse.json({ user: loadSessionUser(userId) });
});
