import { currentSessionKey, getCurrentUser, sessionIsActive, touchLastSeen } from "@/lib/server/auth";
import { connect } from "@/lib/server/realtime";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

const HEARTBEAT_MS = 25_000;

/**
 * Server-Sent Events stream: one per browser tab, carrying every live event
 * for the signed-in user (messages, typing, read receipts, presence, team
 * changes, encryption devices). The client fans these out to whichever views care.
 */
export async function GET(req: Request) {
  const user = await getCurrentUser();
  const session = await currentSessionKey();
  if (!user || !session) return new Response("Not signed in", { status: 401 });
  if (user.mustChangePassword) return new Response("Password change required", { status: 403 });

  const encoder = new TextEncoder();
  let cleanup = () => {};

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      const write = (chunk: string) => {
        try {
          controller.enqueue(encoder.encode(chunk));
        } catch {
          cleanup(); // the stream is already closed
        }
      };
      const disconnect = connect(user.id, {
        send: (event, data) => write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`),
        close: () => cleanup(),
        session,
      });
      touchLastSeen(user.id);
      // every heartbeat re-checks the session: signed out or expired elsewhere
      // means this stream stops too
      const heartbeat = setInterval(() => {
        if (!sessionIsActive(session)) cleanup();
        else write(": ping\n\n");
      }, HEARTBEAT_MS);

      cleanup = () => {
        cleanup = () => {};
        clearInterval(heartbeat);
        disconnect();
        touchLastSeen(user.id);
        try {
          controller.close();
        } catch {
          // already closed
        }
      };
      req.signal.addEventListener("abort", () => cleanup());

      write("retry: 3000\n\n");
      write(`event: ready\ndata: ${JSON.stringify({ userId: user.id })}\n\n`);
    },
    cancel() {
      cleanup();
    },
  });

  return new Response(stream, {
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      // no-transform stops `next start`'s gzip from buffering the stream
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    },
  });
}
