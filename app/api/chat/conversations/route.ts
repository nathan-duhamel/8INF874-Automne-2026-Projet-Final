import { NextResponse } from "next/server";
import { requireUser } from "@/lib/server/auth";
import { listConversations } from "@/lib/server/chat";
import { route } from "@/lib/server/http";
import { teamChatSummary } from "@/lib/server/team-chat";

export const dynamic = "force-dynamic";

export const GET = route(async () => {
  const me = await requireUser();
  return NextResponse.json({ conversations: listConversations(me.id), team: teamChatSummary(me) });
});
