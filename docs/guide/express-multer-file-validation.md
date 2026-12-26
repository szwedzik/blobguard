---
title: "Validate Multer uploads in Express"
description: "Multer's fileFilter only sees the client's filename and MIME type. Validate the real file bytes after Multer in Express, with memory and disk storage examples."
---

# Validate Multer File Uploads in Express

Multer's `fileFilter` runs before the file content is available. Its `file.mimetype` and `file.originalname` come from the client, so a script named `cat.png` and sent as `image/png` passes the filter.

Use Multer for parsing and size limits, then inspect the bytes it received.

```bash
npm install express multer blobguard
```

## Disk storage

```ts
import { randomUUID } from "node:crypto";
import { rename, rm } from "node:fs/promises";
import path from "node:path";
import express from "express";
import multer from "multer";
import { createGuard } from "blobguard";
import { inspectFilePath } from "blobguard/node";

const MAX_BYTES = 15 * 1024 * 1024;

// Keep both folders on the same disk (so rename works) and outside your public folder.
const INCOMING = "uploads/incoming";
const ACCEPTED = "uploads/accepted"; // create this folder at deploy time

const upload = multer({ dest: INCOMING, limits: { fileSize: MAX_BYTES, files: 1 } });

const documentGuard = createGuard({
  maxBytes: MAX_BYTES,
  allow: ["application/pdf", "image/png", "image/jpeg"] as const,
});

const app = express();

app.post("/upload", upload.single("file"), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: "Missing file" });

  try {
    const verdict = await inspectFilePath(documentGuard, req.file.path, {
      filename: req.file.originalname,
      declaredMime: req.file.mimetype,
    });
    if (!verdict.ok) return res.status(422).json({ code: verdict.code });

    const key = `${randomUUID()}.${verdict.extension}`;
    await rename(req.file.path, path.join(ACCEPTED, key));
    return res.status(201).json({ key });
  } finally {
    // Removes rejected files. Does nothing once the file has been moved.
    await rm(req.file.path, { force: true });
  }
});
```

Express 5 passes errors from async handlers to your error middleware. On Express 4, catch them and call `next(error)` yourself.

## Memory storage

For small files, skip the disk and inspect the buffer synchronously:

```ts
import express from "express";
import multer from "multer";
import { createGuard } from "blobguard";

const MAX_BYTES = 2 * 1024 * 1024;
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_BYTES, files: 1 },
});
const avatarGuard = createGuard({
  maxBytes: MAX_BYTES,
  allow: ["image/png", "image/jpeg", "image/webp"] as const,
});

const app = express();

app.post("/avatar", upload.single("avatar"), (req, res) => {
  if (!req.file) return res.status(400).json({ error: "Missing file" });

  const verdict = avatarGuard.inspect(req.file.buffer, {
    filename: req.file.originalname,
    declaredMime: req.file.mimetype,
  });
  if (!verdict.ok) return res.status(422).json({ code: verdict.code });

  return res.json({ mime: verdict.detectedMime, meta: verdict.meta });
});
```

Always set `limits.fileSize` with memory storage. Without it, large uploads can exhaust the process's memory before `blobguard` runs.

## Return 413 for oversized files

Multer reports its own limits as a `MulterError`. Add this after your routes:

```ts
import type { ErrorRequestHandler } from "express";
import multer from "multer";

export const uploadErrors: ErrorRequestHandler = (error, _req, res, next) => {
  if (error instanceof multer.MulterError) {
    const status = error.code === "LIMIT_FILE_SIZE" ? 413 : 400;
    res.status(status).json({ code: error.code });
    return;
  }
  next(error);
};

// app.use(uploadErrors);
```

## Next steps

- Run the [complete example app](https://github.com/szwedzik/blobguard/tree/main/examples/express).
- See every [rejection code](/reference/rejection-codes) and its suggested HTTP status.
- Accepting archives? Read about [zip bombs and Zip Slip](/guide/zip-bomb-zip-slip).
