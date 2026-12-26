---
title: "Next.js file upload validation"
description: "Validate file uploads in Next.js Route Handlers and Server Actions: size limits, real file type from magic bytes, and image pixel limits, with TypeScript examples."
---

# Validate File Uploads in Next.js

`file.type` and `file.name` come from the client, so checking them does not tell you what was uploaded. Validate on the server in three steps: cap the request size, detect the type from the bytes, then check the file's structure before passing it to `sharp` or storage.

```bash
npm install blobguard
```

## Shared guard

Create one guard per kind of upload and reuse it:

```ts
// lib/avatar-guard.ts
import { createGuard } from "blobguard";

export const MAX_BYTES = 4 * 1024 * 1024; // 4 MiB

export const avatarGuard = createGuard({
  maxBytes: MAX_BYTES,
  allow: ["image/png", "image/jpeg", "image/webp"] as const,
  image: { maxPixels: 16_000_000, rejectTrailingData: true },
});
```

## Route Handler

```ts
// app/api/avatar/route.ts
import { NextResponse } from "next/server";
import { MAX_BYTES, avatarGuard } from "@/lib/avatar-guard";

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
    return NextResponse.json({ code: verdict.code }, { status: 422 });
  }

  // Never store under the user's filename.
  const key = `${crypto.randomUUID()}.${verdict.extension}`;
  // await storage.put(key, file, { contentType: verdict.detectedMime });
  return NextResponse.json({ key });
}
```

::: warning Content-Length is only an early exit
A chunked request may have no `Content-Length`. Enforce a hard body limit at your proxy or hosting platform too.
:::

## Server Action

```ts
// app/avatar/actions.ts
"use server";

import { avatarGuard } from "@/lib/avatar-guard";

export async function uploadAvatar(formData: FormData) {
  const file = formData.get("file");
  if (!(file instanceof File)) return { error: "Choose a file first." };

  const verdict = await avatarGuard.inspectBlob(file);
  if (!verdict.ok) return { error: verdict.message, code: verdict.code };

  return { key: `${crypto.randomUUID()}.${verdict.extension}` };
}
```

Server Actions accept 1 MB request bodies by default. To allow more, raise [`bodySizeLimit`](https://nextjs.org/docs/app/api-reference/config/next-config-js/serverActions), checking the docs for your Next.js version because the option's location has changed between releases.

## Hosting limits and large files

Hosts can enforce their own limit before your code runs. [Vercel Functions](https://vercel.com/docs/functions/limitations) accept 4.5 MB by default. For larger files, upload to a quarantine prefix in object storage with a presigned URL, inspect the stored object, and only then move it to its final location.

## Next steps

- Run the [complete example app](https://github.com/szwedzik/blobguard/tree/main/examples/nextjs).
- Return better status codes with the [rejection code table](/reference/rejection-codes).
- Accepting SVG? Read [how to prevent SVG XSS](/guide/svg-upload-xss) first.
- Re-encode accepted images to strip metadata. See the [defense-in-depth checklist](/guide/security-model#defense-in-depth-checklist).
