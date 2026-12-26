---
description: "Install blobguard and validate untrusted file uploads in Hono, Cloudflare Workers, Express, Node.js and the browser with createGuard, inspectBlob and inspectFilePath."
---

# Getting Started

`blobguard` validates untrusted file uploads in sub-millisecond time before they reach image decoders (`sharp`), archive extractors, PDF renderers, or object storage.

## Installation

::: code-group

```bash [npm]
npm install blobguard
```

```bash [pnpm]
pnpm add blobguard
```

```bash [yarn]
yarn add blobguard
```

```bash [bun]
bun add blobguard
```

:::

Dual ESM and CommonJS builds with full `.d.ts` / `.d.cts` declarations and TSDoc comments are included out of the box. Requires Node.js 18+ (or any modern runtime: Bun, Deno, Cloudflare Workers, or browsers).

## Choose Your Integration

### Hono / Cloudflare Workers / Fetch `FormData`

```ts
import { Hono } from "hono";
import { createGuard } from "blobguard";

const avatarGuard = createGuard({
  maxBytes: 5 * 1024 * 1024, // 5 MiB
  allow: ["image/png", "image/jpeg", "image/webp"] as const,
  image: {
    maxWidth: 4096,
    maxHeight: 4096,
    maxPixels: 16_000_000,
    rejectTrailingData: true,
  },
});

const app = new Hono();

app.post("/upload/avatar", async (c) => {
  const body = await c.req.parseBody();
  const file = body["avatar"];
  if (!(file instanceof File)) {
    return c.json({ error: "Missing file" }, 400);
  }

  // Checks file.size before calling file.arrayBuffer().
  // Automatically defaults filename to file.name and declaredMime to file.type.
  const verdict = await avatarGuard.inspectBlob(file);

  if (!verdict.ok) {
    return c.json({ code: verdict.code, message: verdict.message }, 422);
  }

  return c.json({
    mime: verdict.detectedMime,
    extension: verdict.extension,
    meta: verdict.meta,
  });
});
```

### Next.js App Router (`route.ts`)

```ts
import { NextResponse } from "next/server";
import { createGuard } from "blobguard";

const MAX_BYTES = 4 * 1024 * 1024; // 4 MiB

const uploadGuard = createGuard({
  maxBytes: MAX_BYTES,
  allow: ["image/png", "image/jpeg", "image/webp"] as const,
  image: { maxPixels: 16_000_000, rejectTrailingData: true },
});

export async function POST(request: Request) {
  // Check Content-Length first: request.formData() buffers the entire body in memory
  // before blobguard ever sees the File.
  const contentLength = Number(request.headers.get("content-length") ?? 0);
  if (contentLength > MAX_BYTES + 64 * 1024) {
    return NextResponse.json({ code: "FILE_TOO_LARGE" }, { status: 413 });
  }

  const formData = await request.formData();
  const file = formData.get("file");
  if (!(file instanceof File)) {
    return NextResponse.json({ error: "Missing file" }, { status: 400 });
  }

  const verdict = await uploadGuard.inspectBlob(file);
  if (!verdict.ok) {
    return NextResponse.json({ code: verdict.code, message: verdict.message }, { status: 422 });
  }

  return NextResponse.json({ mime: verdict.detectedMime, meta: verdict.meta });
}
```

::: warning Hosting body limits
Serverless platforms enforce request body caps before your route runs — for example, **Vercel Functions cap request bodies at 4.5 MB by default**, returning `413` before `blobguard` executes. For larger uploads, upload directly to object storage (S3 / R2 / GCS presigned URL) and inspect the stored object afterwards.
:::

### Node.js / Express (`blobguard/node`)

When handling disk temp files (for example with `multer` disk storage), use `inspectFilePath` from the Node-only subpath `blobguard/node`. It opens the file without following symlinks and checks its size on the open handle **before** reading it into memory.

```ts
import express from "express";
import multer from "multer";
import { createGuard } from "blobguard";
import { inspectFilePath } from "blobguard/node";

const upload = multer({ dest: "/tmp/uploads" });

const docGuard = createGuard({
  maxBytes: 15 * 1024 * 1024,
  allow: ["application/pdf", "application/zip", "image/png", "image/jpeg"] as const,
});

const app = express();

app.post("/upload", upload.single("file"), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: "Missing upload" });

  const verdict = await inspectFilePath(docGuard, req.file.path, {
    filename: req.file.originalname,
    declaredMime: req.file.mimetype,
  });

  if (!verdict.ok) {
    return res.status(422).json({ code: verdict.code, message: verdict.message });
  }

  res.json({
    ok: true,
    detectedMime: verdict.detectedMime,
    safeFilename: verdict.safeFilename,
    meta: verdict.meta,
  });
});
```

For in-memory `Buffer` or `Uint8Array` uploads, call `inspect()` synchronously:

```ts
const verdict = docGuard.inspect(req.file.buffer, {
  filename: req.file.originalname,
  declaredMime: req.file.mimetype,
});
```

### Browser Pre-Upload Validation

```ts
import { createGuard } from "blobguard";

const guard = createGuard({
  maxBytes: 10 * 1024 * 1024,
  allow: ["image/png", "image/jpeg", "image/webp", "image/gif", "image/svg+xml"] as const,
});

fileInput.addEventListener("change", async () => {
  const file = fileInput.files?.[0];
  if (!file) return;

  const verdict = await guard.inspectBlob(file);
  if (!verdict.ok) {
    console.warn(`Upload blocked (${verdict.code}): ${verdict.message}`);
    fileInput.value = "";
  }
});
```

### TypeScript Narrowing & Reusable Sub-Policies

```ts
import {
  createGuard,
  type GuardAcceptance,
  type GuardRejection,
  type ImagePolicy,
} from "blobguard";

const strictImage: ImagePolicy = {
  maxWidth: 4096,
  maxHeight: 4096,
  maxPixels: 16_000_000,
  rejectTrailingData: true,
};

const guard = createGuard({
  maxBytes: 8 * 1024 * 1024,
  allow: ["image/png", "image/jpeg", "image/webp"] as const,
  image: strictImage,
});

const verdict = guard.inspect(bytes, { filename: "photo.jpg" });
if (verdict.ok) {
  const ok: GuardAcceptance = verdict;
  console.log(ok.detectedMime, ok.meta.width, ok.meta.height);
} else {
  const err: GuardRejection = verdict;
  console.warn(err.code, err.message, err.details);
}
```
