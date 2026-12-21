# blobguard

Zero-dependency, universal TypeScript pre-flight security validator for untrusted file uploads.

`blobguard` inspects raw bytes (`Uint8Array`, Node `Buffer`, Web `Blob`/`File`, or disk paths) in sub-millisecond time **before** untrusted uploads reach image decoders (`sharp`), archive extractors, PDF renderers, or object storage.

- **Zero runtime dependencies** — every binary and token scanner is written from scratch on `Uint8Array` / `DataView`.
- **Universal runtime** — `blobguard` runs identically in Node.js, Bun, Deno, Cloudflare Workers, and browsers (zero `node:*` imports in the root entrypoint).
- **Fail-closed security** — malformed headers, truncated files, ZIP64 sentinels, invalid UTF-8, and bounded-loop violations are rejected deterministically.
- **Pooled `Buffer` safe** — works seamlessly on `Uint8Array.subarray()` slices and pooled Node `Buffer` instances with non-zero `byteOffset`.

---

## Installation

```bash
npm install blobguard
```

Dual ESM and CommonJS builds with full TypeScript declarations are included out of the box.

---

## Quickstart

### Hono / Cloudflare Workers / Fetch `FormData`

```ts
import { Hono } from "hono";
import { createGuard } from "blobguard";

const avatarGuard = createGuard({
  maxBytes: 5 * 1024 * 1024, // 5 MiB
  allow: ["image/png", "image/jpeg", "image/webp"],
  image: {
    maxWidth: 4096,
    maxHeight: 4096,
    maxPixels: 12_000_000,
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

  // Checks file.size BEFORE calling file.arrayBuffer(), and automatically
  // verifies file.name and file.type against the detected magic bytes.
  const verdict = await avatarGuard.inspectBlob(file);

  if (!verdict.ok) {
    return c.json({ error: verdict.code, message: verdict.message }, 422);
  }

  // Safe to pass to sharp / R2 / S3
  return c.json({
    mime: verdict.detectedMime,
    ext: verdict.extension,
    width: verdict.meta.width,
    height: verdict.meta.height,
  });
});
```

### Node.js / Express (Memory `Buffer` or Disk Temp File)

```ts
import express from "express";
import multer from "multer";
import { createGuard } from "blobguard";
import { inspectFilePath } from "blobguard/node";

const upload = multer({ dest: "/tmp/uploads" });

const docGuard = createGuard({
  maxBytes: 15 * 1024 * 1024,
  allow: ["application/pdf", "application/zip", "image/png", "image/jpeg"],
});

const app = express();

app.post("/upload", upload.single("file"), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: "Missing upload" });

  // Checks fs.stat().size BEFORE opening or reading bytes from disk.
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

For in-memory `Buffer` or `Uint8Array` payloads, call `guard.inspect(buffer, context)` synchronously:

```ts
const verdict = docGuard.inspect(req.file.buffer, {
  filename: req.file.originalname,
  declaredMime: req.file.mimetype,
});
```

### Browser Pre-Upload Check

```ts
import { createGuard } from "blobguard";

const guard = createGuard({
  maxBytes: 10 * 1024 * 1024,
  allow: ["image/png", "image/jpeg", "image/webp", "image/gif", "image/svg+xml"],
});

fileInput.addEventListener("change", async () => {
  const file = fileInput.files?.[0];
  if (!file) return;

  const verdict = await guard.inspectBlob(file);
  if (!verdict.ok) {
    alert(`Upload blocked (${verdict.code}): ${verdict.message}`);
    fileInput.value = "";
  }
});
```

---

## Supported Formats & Threat Coverage

| Format | MIME | What `blobguard` Validates & Blocks |
| :--- | :--- | :--- |
| **PNG** | `image/png` | 8-byte signature, `IHDR` dimensions (`width`, `height`, `width * height` pixel floods), bounded chunk walk to `IEND`, duplicate `IHDR`, optional trailing polyglot data after `IEND`. |
| **JPEG** | `image/jpeg` | `SOI` marker, bounded segment walk (blocks zero-length / infinite-loop segments), `SOFn` frame dimensions & pixel floods, optional scan walk to `EOI` for trailing data detection. |
| **WebP** | `image/webp` | `RIFF`/`WEBP` container bounds, `VP8 ` (lossy), `VP8L` (lossless), `VP8X` (extended 24-bit canvas), plus nested bitstream and `ANMF` animation frame dimension checks. |
| **GIF** | `image/gif` | `GIF87a`/`GIF89a` logical screen dimensions, bounded extension/sub-block/frame walk to trailer (`0x3B`), per-frame dimension checks, optional trailing data detection. |
| **ZIP** | `application/zip` | Raw EOCD + Central Directory header parsing (**never decompresses**): entry count cap, total uncompressed size cap, per-entry & aggregate compression-ratio zip bombs, Zip Slip (`../`, leading `/`, Windows drive letters, null bytes), encrypted entries, nested archives (`.zip`, `.tar`, `.gz`, `.tgz`, `.rar`, `.7z`, `.jar`, `.apk`), ZIP64 fail-closed rejection. |
| **SVG** | `image/svg+xml` | Fatal UTF-8 validation, linear XML/HTML token & attribute scan with entity + CSS escape decoding: blocks `<script>`, `<foreignObject>`, `<iframe>`, `<embed>`, `<object>`, `on*` event attributes, SMIL `on*` / script animations, `javascript:` / `vbscript:` / `data:text/html` URIs, `<!DOCTYPE` & `<!ENTITY` (XXE/Billion Laughs), and external `http:` / `https:` / `//` references (SSRF/tracking) in attributes, CSS `url()`, `@import`, and `<?xml-stylesheet?>`. |
| **PDF** | `application/pdf` | `%PDF-X.Y` header (first 1024 bytes) + `%%EOF` trailer check, plus a linear hex-escape-aware (`/J#61vaScript`) scan blocking `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/RichMedia`, `/XFA`, `/SubmitForm`, `/GoToR`. |

Cross-format pipeline protections applied before format inspection:
- **Pre-read size gate** (`EMPTY_FILE`, `FILE_TOO_SMALL`, `FILE_TOO_LARGE`) before reading `Blob` or disk bytes into RAM.
- **Filename hygiene** (`UNSAFE_FILENAME`): blocks path separators, `..`, null bytes, ASCII/C1 controls, Unicode BiDi spoofing controls (`U+202A–U+202E`, `U+2066–U+2069`, marks), trailing dots, excessive length, and dangerous double extensions (`.php.jpg`, `.exe.png`, `.html.pdf`, `.js.svg`, etc.).
- **True magic-byte sniffing & spoofing checks** (`UNSUPPORTED_TYPE`, `DISALLOWED_MIME`, `MIME_MISMATCH`, `EXTENSION_MISMATCH`).

### Non-Goals

- **Not an antivirus / malware signature engine.** Pair with ClamAV or EDR scanning when accepting general archives or documents from untrusted users.
- **Read-only inspection only.** `blobguard` never mutates, strips metadata from, sanitizes, or re-encodes files. Continue to re-encode raster avatars downstream, serve user uploads from an isolated domain with `Content-Disposition: attachment` / strict `Content-Security-Policy`, and extract archives safely.

---

## Policy Reference

`createGuard(policy)` validates configuration eagerly (throwing `RangeError` / `TypeError` on invalid limits) and returns an immutable `UploadGuard`.

```ts
interface GuardPolicy {
  maxBytes: number;                  // Required (> 0, finite)
  minBytes?: number;                 // Default: 1
  allow: AllowedMime[];              // Required (non-empty)
  strictMimeMatch?: boolean;         // Default: true
  strictExtensionMatch?: boolean;    // Default: true

  filename?: {
    blockDoubleExtensions?: boolean; // Default: true
    maxLength?: number;              // Default: 255
  };

  image?: {
    maxWidth?: number;               // Default: 8192
    maxHeight?: number;              // Default: 8192
    maxPixels?: number;              // Default: 25_000_000
    rejectTrailingData?: boolean;    // Default: false (emits warning when false)
  };

  zip?: {
    maxEntries?: number;             // Default: 500
    maxUncompressedBytes?: number;   // Default: 52_428_800 (50 MiB)
    maxCompressionRatio?: number;    // Default: 100
    blockPathTraversal?: boolean;    // Default: true
    blockEncrypted?: boolean;        // Default: true
    blockNestedArchives?: boolean;   // Default: true
  };

  svg?: {
    rejectActiveContent?: boolean;      // Default: true
    rejectExternalReferences?: boolean; // Default: true
    rejectDtd?: boolean;                // Default: true
  };

  pdf?: {
    rejectActiveContent?: boolean;   // Default: true
  };
}
```

### Verdict Shape

```ts
type GuardVerdict =
  | {
      ok: true;
      detectedMime: AllowedMime;
      extension: string;       // Canonical lowercase extension without dot (e.g. "png", "jpg")
      size: number;
      safeFilename?: string;   // Trimmed filename when context.filename / File.name was provided
      meta: {
        width?: number;
        height?: number;
        pixels?: number;
        zipEntries?: number;
        zipUncompressedBytes?: number;
      };
      warnings: string[];
    }
  | {
      ok: false;
      code: RejectionCode;
      message: string;
      detectedMime?: AllowedMime;
      details?: Record<string, unknown>;
    };
```

### Rejection Codes

| Category | Codes |
| :--- | :--- |
| **Size & Type** | `EMPTY_FILE`, `FILE_TOO_SMALL`, `FILE_TOO_LARGE`, `UNSUPPORTED_TYPE`, `DISALLOWED_MIME`, `MIME_MISMATCH`, `EXTENSION_MISMATCH`, `UNSAFE_FILENAME`, `MALFORMED_FILE` |
| **Images** | `IMAGE_DIMENSIONS_EXCEEDED`, `IMAGE_PIXEL_FLOOD`, `TRAILING_DATA_DETECTED` |
| **ZIP** | `ZIP_TOO_MANY_ENTRIES`, `ZIP_UNCOMPRESSED_TOO_LARGE`, `ZIP_BOMB_RATIO`, `ZIP_PATH_TRAVERSAL`, `ZIP_ENCRYPTED_ENTRY`, `ZIP_NESTED_ARCHIVE` |
| **SVG** | `SVG_ACTIVE_CONTENT`, `SVG_EXTERNAL_REFERENCE`, `SVG_DTD_DISALLOWED` |
| **PDF** | `PDF_ACTIVE_CONTENT` |

---

## License

[MIT](./LICENSE)
