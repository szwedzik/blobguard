import { NextResponse } from "next/server";
import { MAX_BYTES, avatarGuard } from "../../../lib/avatar-guard";

export async function POST(request: Request) {
  // formData() buffers the whole body, so reject oversized requests first.
  const contentLength = Number(request.headers.get("content-length") ?? 0);
  if (contentLength > MAX_BYTES + 64 * 1024) {
    return NextResponse.json({ code: "FILE_TOO_LARGE" }, { status: 413 });
  }

  const file = (await request.formData()).get("file");
  if (!(file instanceof File)) {
    return NextResponse.json({ error: "Missing file" }, { status: 400 });
  }

  const verdict = await avatarGuard.inspectBlob(file);
  if (!verdict.ok) {
    return NextResponse.json({ code: verdict.code, message: verdict.message }, { status: 422 });
  }

  // Store `file` under this generated key, never under the user's filename.
  const key = `${crypto.randomUUID()}.${verdict.extension}`;
  return NextResponse.json({ key, mime: verdict.detectedMime, meta: verdict.meta });
}
