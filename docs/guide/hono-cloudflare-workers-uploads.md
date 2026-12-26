---
title: "Validate uploads in Hono and Cloudflare Workers"
description: "Check file uploads in a Hono app on Cloudflare Workers before writing them to R2: body limits, magic-byte type detection and image pixel limits, with no Node.js APIs."
---

# Validate File Uploads in Hono and Cloudflare Workers

Many upload libraries need Node.js streams, a filesystem or native modules. The main `blobguard` entry point uses only web-standard APIs, so it runs in Workers without a Node.js compatibility flag.

```bash
npm install hono blobguard
```

## Validate, then write to R2

```ts
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { createGuard } from "blobguard";

type Env = { Bindings: { UPLOADS: R2Bucket } };

const MAX_BYTES = 5 * 1024 * 1024;

const imageGuard = createGuard({
  maxBytes: MAX_BYTES,
  allow: ["image/png", "image/jpeg", "image/webp"] as const,
  image: { maxPixels: 16_000_000, rejectTrailingData: true },
});

const app = new Hono<Env>();

app.post(
  "/images",
  // Runs before the multipart body is parsed; allows some room for form overhead.
  bodyLimit({
    maxSize: MAX_BYTES + 64 * 1024,
    onError: (c) => c.json({ code: "FILE_TOO_LARGE" }, 413),
  }),
  async (c) => {
    const { image } = await c.req.parseBody();
    if (!(image instanceof File)) return c.json({ error: "Missing image" }, 400);

    const verdict = await imageGuard.inspectBlob(image);
    if (!verdict.ok) return c.json({ code: verdict.code }, 422);

    const key = `${crypto.randomUUID()}.${verdict.extension}`;
    await c.env.UPLOADS.put(key, await image.arrayBuffer(), {
      httpMetadata: { contentType: verdict.detectedMime },
    });
    return c.json({ key }, 201);
  },
);

export default app;
```

Store `verdict.detectedMime`, not `image.type`. R2 can return the stored content type when it serves the file, so a client-supplied `text/html` would be a problem.

## Files uploaded straight to R2

With a presigned URL the bytes never pass through your Worker. Upload to a quarantine prefix, then inspect the object before publishing it:

```ts
import { createGuard } from "blobguard";

const guard = createGuard({
  maxBytes: 20 * 1024 * 1024,
  allow: ["application/pdf"] as const,
});

export async function publish(bucket: R2Bucket, quarantineKey: string): Promise<string | null> {
  const object = await bucket.get(quarantineKey);
  if (object === null) return null;

  // Check the size before reading the object into memory.
  if (object.size > 20 * 1024 * 1024) {
    await bucket.delete(quarantineKey);
    return null;
  }

  const bytes = new Uint8Array(await object.arrayBuffer());
  const verdict = guard.inspect(bytes);
  if (!verdict.ok) {
    await bucket.delete(quarantineKey);
    return null;
  }

  const key = `public/${crypto.randomUUID()}.${verdict.extension}`;
  await bucket.put(key, bytes, { httpMetadata: { contentType: verdict.detectedMime } });
  await bucket.delete(quarantineKey);
  return key;
}
```

`blobguard` reads the whole file into memory, so keep `maxBytes` well below your Worker's memory limit.

## Next steps

- Run the [complete example app](https://github.com/szwedzik/blobguard/tree/main/examples/hono-workers).
- Tune limits in the [policy reference](/reference/policy).
- Read what `blobguard` [does not protect against](/guide/security-model#non-goals).
