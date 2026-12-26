import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { createGuard } from "blobguard";

type Env = { Bindings: { UPLOADS: R2Bucket } };

const MAX_BYTES = 5 * 1024 * 1024;
const guard = createGuard({
  maxBytes: MAX_BYTES,
  allow: ["image/png", "image/jpeg", "image/webp"],
  image: { maxPixels: 12_000_000, rejectTrailingData: true },
});

const app = new Hono<Env>();

app.get("/", (c) =>
  c.html(`<!doctype html><title>blobguard + Hono</title>
<form action="/images" method="post" enctype="multipart/form-data">
  <label>PNG, JPEG or WebP <input type="file" name="image" required></label>
  <button>Upload</button>
</form>`),
);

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

    const verdict = await guard.inspectBlob(image);
    if (!verdict.ok) return c.json({ code: verdict.code, message: verdict.message }, 422);

    const key = `${crypto.randomUUID()}.${verdict.extension}`;
    await c.env.UPLOADS.put(key, await image.arrayBuffer(), {
      httpMetadata: { contentType: verdict.detectedMime },
    });
    return c.json({ key, mime: verdict.detectedMime, meta: verdict.meta }, 201);
  },
);

export default app;
