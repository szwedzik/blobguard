import { randomUUID } from "node:crypto";
import { mkdir, rename, rm } from "node:fs/promises";
import path from "node:path";
import express from "express";
import multer from "multer";
import { createGuard } from "blobguard";
import { inspectFilePath } from "blobguard/node";

const MAX_BYTES = 5 * 1024 * 1024;
const INCOMING = "uploads/incoming";
const ACCEPTED = "uploads/accepted";
await mkdir(ACCEPTED, { recursive: true });

const upload = multer({ dest: INCOMING, limits: { fileSize: MAX_BYTES, files: 1 } });
const guard = createGuard({
  maxBytes: MAX_BYTES,
  allow: ["image/png", "image/jpeg", "image/webp", "application/pdf"],
  image: { maxPixels: 16_000_000 },
});

const app = express();

app.get("/", (_req, res) => {
  res.send(`<!doctype html><title>blobguard + Express</title>
<form action="/upload" method="post" enctype="multipart/form-data">
  <label>PNG, JPEG, WebP or PDF <input type="file" name="file" required></label>
  <button>Upload</button>
</form>`);
});

app.post("/upload", upload.single("file"), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: "Missing file" });

  try {
    const verdict = await inspectFilePath(guard, req.file.path, {
      filename: req.file.originalname,
      declaredMime: req.file.mimetype,
    });
    if (!verdict.ok) {
      return res.status(422).json({ code: verdict.code, message: verdict.message });
    }

    const key = `${randomUUID()}.${verdict.extension}`;
    await rename(req.file.path, path.join(ACCEPTED, key));
    return res.status(201).json({ key, mime: verdict.detectedMime, meta: verdict.meta });
  } finally {
    // Removes rejected files. Does nothing once the file has been moved.
    await rm(req.file.path, { force: true });
  }
});

app.use((error, _req, res, next) => {
  if (!(error instanceof multer.MulterError)) return next(error);
  res.status(error.code === "LIMIT_FILE_SIZE" ? 413 : 400).json({ code: error.code });
});

app.listen(3000, () => console.log("http://localhost:3000"));
