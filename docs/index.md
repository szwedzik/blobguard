---
layout: page
title: File upload validation and security for TypeScript
description: "blobguard is a zero-dependency TypeScript library that inspects uploaded file bytes and blocks pixel floods, zip bombs, Zip Slip, SVG XSS and active PDFs before they reach your parsers."
---

<HomePage>
<template #code>

::: code-group

```ts [Web / Workers]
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

const verdict = await avatarGuard.inspectBlob(file);

if (!verdict.ok) {
  return Response.json(
    { code: verdict.code, message: verdict.message },
    { status: 422 },
  );
}

// Safe to pass to sharp, R2, S3, or another downstream processor
console.log(verdict.detectedMime, verdict.meta.width, verdict.meta.height);
```

```ts [Node.js]
import { createGuard } from "blobguard";
import { inspectFilePath } from "blobguard/node";

const docGuard = createGuard({
  maxBytes: 15 * 1024 * 1024, // 15 MiB
  allow: [
    "application/pdf",
    "application/zip",
    "image/png",
    "image/jpeg",
  ] as const,
});

// Opens without following symlinks and checks size before reading.
const verdict = await inspectFilePath(docGuard, req.file.path, {
  filename: req.file.originalname,
  declaredMime: req.file.mimetype,
});

if (!verdict.ok) {
  return res.status(422).json({
    code: verdict.code,
    message: verdict.message,
  });
}

res.json({ ok: true, mime: verdict.detectedMime, meta: verdict.meta });
```

:::

</template>
<template #prompt>

```text
Add pre-flight file upload security validation to this repo using `blobguard`.

1. Read https://szwedzik.github.io/blobguard/llms.txt (and llms-full.txt if needed) before writing code.
2. Install `blobguard` using the package manager already used by this repo.
3. Find every file upload handler or route in the codebase and add a `createGuard(...)` validator with tight `maxBytes` and `allow` MIME lists tailored to each endpoint:
   - Use `await guard.inspectBlob(file)` for Web `File`/`Blob` uploads (checks size before reading).
   - Use `guard.inspect(bytes, { filename, declaredMime })` for in-memory `Uint8Array`/`Buffer` payloads.
   - Use `await inspectFilePath(guard, path, { filename, declaredMime })` from `blobguard/node` for temp files on disk.
4. Branch on `verdict.ok` and map `verdict.code` (never `verdict.message`) to HTTP status codes (400 / 413 / 415 / 422). Store uploads under generated keys, never user-supplied filenames, and keep safe download headers.
5. Add focused tests covering accepted and rejected uploads, then run the repo's typecheck and test suite.
```

</template>
</HomePage>
