import { getCurrentUser } from "@/lib/server/auth";
import { HttpError, route } from "@/lib/server/http";
import { canRead, getMedia, readBlob } from "@/lib/server/media";

export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ mediaId: string }> };

/**
 * Serves an encrypted attachment after checking the viewer may see it. Media IDs are
 * random and unguessable, but that's only a second line: the permission check is what
 * counts. Anything we can't show is a 404, so the response doesn't reveal whether a
 * file exists. The bytes are ciphertext: the browser decrypts them with the key that
 * travelled inside the (end-to-end encrypted) message.
 */
export const GET = route<Ctx>(async (req, { params }) => {
  const { mediaId } = await params;
  const viewer = await getCurrentUser();
  if (!viewer) throw new HttpError(401, "Not signed in");
  const media = getMedia(mediaId);
  if (!media || viewer.mustChangePassword || !canRead(media, viewer)) throw new HttpError(404, "Not found");

  const etag = `"${media.sha256}"`;
  const headers = new Headers({
    "Content-Type": "application/octet-stream",
    "Content-Disposition": `attachment; filename="${media.id}"`,
    "Content-Security-Policy": "default-src 'none'; sandbox",
    "X-Content-Type-Options": "nosniff",
    "Cross-Origin-Resource-Policy": "same-origin",
    ETag: etag,
    // revalidate every time, so the permission check runs again (a cheap 304)
    "Cache-Control": "private, no-cache",
  });
  if (req.headers.get("if-none-match") === etag) return new Response(null, { status: 304, headers });

  const data = readBlob(media.sha256);
  if (!data) throw new HttpError(404, "Not found");
  headers.set("Content-Length", String(data.length));
  return new Response(new Uint8Array(data), { headers });
});
