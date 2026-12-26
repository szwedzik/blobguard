import { randomUUID } from "node:crypto";
import express from "express";
import multer from "multer";
import { createGuard } from "blobguard";

const MAX_BYTES = 5 * 1024 * 1024;

// Memory storage suits small files. For large ones, use disk storage with `inspectFilePath`:
// https://szwedzik.github.io/blobguard/guide/express-multer-file-validation#disk-storage
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_BYTES, files: 1 },
});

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

app.post("/upload", upload.single("file"), (req, res) => {
  if (!req.file) return res.status(400).json({ error: "Missing file" });

  const verdict = guard.inspect(req.file.buffer, {
    filename: req.file.originalname,
    declaredMime: req.file.mimetype,
  });
  if (!verdict.ok) {
    return res.status(422).json({ code: verdict.code, message: verdict.message });
  }

  // Store `req.file.buffer` under this generated key, never under the user's filename.
  const key = `${randomUUID()}.${verdict.extension}`;
  return res.status(201).json({ key, mime: verdict.detectedMime, meta: verdict.meta });
});

app.use((error, _req, res, next) => {
  if (!(error instanceof multer.MulterError)) return next(error);
  res.status(error.code === "LIMIT_FILE_SIZE" ? 413 : 400).json({ code: error.code });
});

app.listen(3000, () => console.log("http://localhost:3000"));
