# blobguard

[![CI](https://github.com/szwedzik/blobguard/actions/workflows/ci.yml/badge.svg)](https://github.com/szwedzik/blobguard/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/blobguard.svg)](https://www.npmjs.com/package/blobguard)
[![Docs](https://img.shields.io/badge/docs-GitHub%20Pages-881351)](https://szwedzik.github.io/blobguard/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](./package.json)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18469/badge)](https://www.bestpractices.dev/projects/18469)
[![Socket Badge](https://badge.socket.dev/npm/package/blobguard)](https://socket.dev/npm/package/blobguard)

**Validate untrusted file uploads in Node.js, edge runtimes and browsers.** A file's extension and `Content-Type` are chosen by whoever uploads it, and matching magic bytes do not make it safe: a tiny PNG can declare 4 billion pixels, a ZIP can write outside its folder, and an SVG can run JavaScript.

`blobguard` detects the real type of PNG, JPEG, WebP, GIF, SVG, PDF and ZIP files, then rejects pixel floods, zip bombs, Zip Slip paths, SVG XSS and active PDF content. It has zero dependencies and inspects raw bytes (`Uint8Array`, Node `Buffer`, Web `Blob`/`File`, or disk paths) in sub-millisecond time **before** files reach image decoders (`sharp`), archive extractors, PDF renderers, or object storage.

**[Interactive Documentation & Live Browser Playground →](https://szwedzik.github.io/blobguard/)**

---

## Why `blobguard`?

- **Zero runtime dependencies** — every magic-byte sniffer, binary header parser, and token scanner is written from scratch on `Uint8Array` / `DataView`.
- **Universal runtime** — the root entrypoint (`blobguard`) contains zero `node:*` imports (enforced by both `tsconfig.universal.json` and `scripts/verify-dist.mjs`). Runs identically in Node.js 18+, Bun, Deno, Cloudflare Workers, and browsers.
- **Fail-closed & bounded** — malformed headers, truncated buffers, ZIP64 structures, invalid UTF-8, and excessive chunk/segment loops are rejected deterministically. Zero backtracking regexes run on untrusted content.
- **Pooled `Buffer` safe** — every `DataView` is constructed strictly over `(bytes.buffer, bytes.byteOffset, bytes.byteLength)`, so `.subarray()` slices and pooled Node `Buffer` instances cannot escape their view.
- **Pre-read size gates** — `inspectBlob` checks `blob.size` before calling `arrayBuffer()`; `blobguard/node`'s `inspectFilePath` opens the file without following symlinks and checks `fstat().size` on the handle before reading from disk.

---

## Installation

```bash
npm install blobguard
```

Dual ESM and CommonJS builds with full TypeScript declarations (`.d.ts` and `.d.cts`) and TSDoc comments are included out of the box.

---

## Fail-Closed Pipeline

Every call runs these six stages in strict order and stops on the first failure:

| Stage | Check                                                                                                                                                                                  | Rejection Codes                                          |
| :---- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------- |
| **1** | **Pre-read size gate** (`inspectBlob` / `inspectFilePath` only) — checks `blob.size` or the open handle's `fstat().size` before loading bytes into RAM.                                | `EMPTY_FILE`, `FILE_TOO_SMALL`, `FILE_TOO_LARGE`         |
| **2** | **Byte size gate** — re-checks actual `bytes.byteLength` so a lying `Blob.size` cannot bypass limits.                                                                                  | `EMPTY_FILE`, `FILE_TOO_SMALL`, `FILE_TOO_LARGE`         |
| **3** | **Filename hygiene** — checks length, null/control/BiDi characters, lone surrogates, path separators, `:`, `..`, trailing dots, Windows device names, and dangerous double extensions. | `UNSAFE_FILENAME`                                        |
| **4** | **Magic-byte sniffing** — identifies the true type solely from bytes (never trusts `Content-Type` or extensions).                                                                      | `UNSUPPORTED_TYPE`                                       |
| **5** | **Allowlist & consistency** — checks `policy.allow`, normalized `declaredMime` (strips `;params`, maps `image/jpg` → `image/jpeg`), and canonical file extensions.                     | `DISALLOWED_MIME`, `MIME_MISMATCH`, `EXTENSION_MISMATCH` |
| **6** | **Format inspector** — runs the bounded binary or token scanner for the detected MIME type.                                                                                            | `MALFORMED_FILE`, format-specific codes                  |

---

## Quickstarts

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
  // verifies file.name and file.type against detected magic bytes.
  const verdict = await avatarGuard.inspectBlob(file);

  if (!verdict.ok) {
    return c.json({ code: verdict.code, message: verdict.message }, 422);
  }

  return c.json({
    mime: verdict.detectedMime,
    extension: verdict.extension,
    width: verdict.meta.width,
    height: verdict.meta.height,
  });
});
```

### Node.js / Express (`blobguard/node` & Memory `Buffer`)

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

  // Opens without following symlinks and checks the size BEFORE reading bytes from disk.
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
    alert(`Upload blocked (${verdict.code}): ${verdict.message}`);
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

---

## Supported Formats & Threat Coverage

| Format   | MIME              | Magic Bytes                   | What `blobguard` Validates & Blocks                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| :------- | :---------------- | :---------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **PNG**  | `image/png`       | `89 50 4E 47 0D 0A 1A 0A`     | `IHDR` length/dimensions, pixel-flood & dimension caps, APNG `fcTL` frame and cumulative frame-pixel caps, bounded chunk walk to `IEND`, duplicate `IHDR`, optional trailing polyglot data.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| **JPEG** | `image/jpeg`      | `FF D8 FF`                    | Bounded marker walk through `EOI` (blocks zero-length and looping segments, multiple `SOFn`, missing `SOS`/`EOI`), `SOFn` dimension & pixel-flood caps, trailing data after `EOI`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| **WebP** | `image/webp`      | `RIFF....WEBP`                | `RIFF` container bounds, `VP8 ` (lossy), `VP8L` (lossless), `VP8X` (extended 24-bit canvas), plus nested bitstream, `ANMF` frame and `ANMF` sub-chunk bitstream dimension checks and cumulative frame-pixel caps.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| **GIF**  | `image/gif`       | `GIF87a` / `GIF89a`           | Logical screen, per-frame and cumulative frame-pixel dimensions, bounded extension/sub-block/frame walk to trailer (`0x3B`), optional trailing data.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| **ZIP**  | `application/zip` | `50 4B 03 04` / `50 4B 05 06` | Raw EOCD + Central Directory parsing (**never decompresses**): entry count cap, total uncompressed cap, per-entry, aggregate & whole-archive bomb ratios, Central Directory ↔ Local File Header consistency, overlapping-entry (Fifield) bombs, orphan local headers, ambiguous EOCDs, Zip Slip (`../`, leading `/`, Windows drives, null bytes, symlink entries from any host system, Info-ZIP Unicode Path names), encrypted entries, nested archives (`.zip`, `.tar`, `.gz`, `.tgz`, `.rar`, `.7z`, `.jar`, `.apk`), ZIP64 fail-closed rejection (sentinels, extra fields, EOCD locator).                                                                                                                            |
| **SVG**  | `image/svg+xml`   | Valid UTF-8 + `<svg` root     | Fatal UTF-8 decode, linear XML/HTML scanner with HTML/XML entity & CSS escape decoding: blocks `<script>`, `<foreignObject>`, `<iframe>`, `<embed>`, `<object>`, `on*` handlers, SMIL script animations, XSLT (any non-CSS `<?xml-stylesheet?>`, `<xsl:stylesheet>`, XSLT namespace declarations), `javascript:`/`vbscript:` URIs and every `data:` URI except raster images, `<!DOCTYPE>`/`<!ENTITY>` (XXE), markup that HTML and XML parse differently (`--` or `<!-->` comments, `>` inside processing instructions, unknown `<!` declarations, lowercase or misplaced CDATA), and any external reference (any URI scheme, `//host`) in attributes, SMIL values, `srcset`, CSS `url()`, `image-set()` and `@import`. |
| **PDF**  | `application/pdf` | `%PDF-` (first 1024 bytes)    | `%PDF-X.Y` header and trailing `%%EOF` check, plus linear `#XX` hex-escape-aware scan blocking `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile(s)`, `/EF`, `/RichMedia`, `/XFA`, `/SubmitForm`, `/GoToR`, `/GoToE`, `/ImportData`, `/Rendition`, `/Sound`, `/Movie`, `/Named`, and `/Encrypt`.                                                                                                                                                                                                                                                                                                                                                                                                    |

### Non-Goals & Defense-in-Depth

- **Not an antivirus / malware signature scanner.** Pair with ClamAV or EDR scanning when accepting general documents or archives from untrusted users.
- **No decompression of PDF `/ObjStm` streams or ZIP payloads.** `blobguard` stays fast and bounded by avoiding zlib decompression entirely; the PDF scan reads raw bytes (so names inside compressed PDF 1.5+ `/ObjStm` object streams are not seen), and ZIP size/ratio limits enforce **declared** header sizes (downstream extractors must still cap bytes written).
- **Read-only inspection.** `blobguard` never mutates, strips metadata from, sanitizes, or re-encodes files. Re-encoding raster images (for example with `sharp`) is the only complete defense against payloads hidden inside image metadata chunks (`tEXt`, `COM`, `EXIF`). Continue to serve user uploads from an isolated domain with `Content-Disposition: attachment` and strict `Content-Security-Policy`, and extract archives with safe path checks.

---

## Policy Reference

`createGuard(policy)` validates configuration eagerly (throwing `RangeError` or `TypeError` on invalid limits) and returns an immutable `UploadGuard`.

| Option                           | Type                     | Default      | Description                                                                                                                                  |
| :------------------------------- | :----------------------- | :----------- | :------------------------------------------------------------------------------------------------------------------------------------------- |
| `maxBytes`                       | `number`                 | _Required_   | Maximum file size in bytes (finite, `> 0`).                                                                                                  |
| `minBytes`                       | `number`                 | `1`          | Minimum file size in bytes (finite, `>= 0`, `<= maxBytes`).                                                                                  |
| `allow`                          | `readonly AllowedMime[]` | _Required_   | Non-empty allowlist of permitted MIME types.                                                                                                 |
| `strictMimeMatch`                | `boolean`                | `true`       | Reject mismatches between `declaredMime` and detected MIME.                                                                                  |
| `strictExtensionMatch`           | `boolean`                | `true`       | Reject mismatches between filename extension and detected MIME.                                                                              |
| `filename.blockDoubleExtensions` | `boolean`                | `true`       | Reject dangerous inner extensions (e.g., `.php.jpg`, `.exe.png`).                                                                            |
| `filename.maxLength`             | `number`                 | `255`        | Maximum filename length (positive integer).                                                                                                  |
| `image.maxWidth`                 | `number`                 | `8192`       | Maximum image width in pixels.                                                                                                               |
| `image.maxHeight`                | `number`                 | `8192`       | Maximum image height in pixels.                                                                                                              |
| `image.maxPixels`                | `number`                 | `25_000_000` | Maximum `width * height` per image or frame (checked before width/height). Animated GIF/APNG/WebP frames may total at most `16 × maxPixels`. |
| `image.rejectTrailingData`       | `boolean`                | `false`      | Reject bytes after `IEND` / `EOI` / `RIFF` end / GIF trailer (otherwise warns).                                                              |
| `zip.maxEntries`                 | `number`                 | `500`        | Maximum Central Directory entries (positive integer).                                                                                        |
| `zip.maxUncompressedBytes`       | `number`                 | `52_428_800` | Maximum total declared uncompressed size (50 MiB).                                                                                           |
| `zip.maxCompressionRatio`        | `number`                 | `100`        | Maximum `uncompressed / compressed` ratio (entries & aggregate `> 4 KiB`, and against real archive size); rejects overlapping entries.       |
| `zip.blockPathTraversal`         | `boolean`                | `true`       | Block `..`, leading `/` or `\`, Windows drives, null bytes (name and Unicode Path field), and symlink entries.                               |
| `zip.blockEncrypted`             | `boolean`                | `true`       | Block encrypted flag bits 0/6 and WinZip AES method 99.                                                                                      |
| `zip.blockNestedArchives`        | `boolean`                | `true`       | Block nested `.zip`, `.tar`, `.gz`, `.tgz`, `.rar`, `.7z`, `.jar`, `.apk`.                                                                   |
| `svg.rejectActiveContent`        | `boolean`                | `true`       | Block active elements, `on*` attributes, SMIL scripts, and active URIs.                                                                      |
| `svg.rejectExternalReferences`   | `boolean`                | `true`       | Block any URI scheme and `//` in URI attributes, SMIL values, CSS `url()`/`image-set()`, `@import`, PIs.                                     |
| `svg.rejectDtd`                  | `boolean`                | `true`       | Block `<!DOCTYPE>` and `<!ENTITY>` declarations.                                                                                             |
| `pdf.rejectActiveContent`        | `boolean`                | `true`       | Block active PDF name tokens (with `#XX` hex-escape normalization).                                                                          |

### Verdict Shape

```ts
type GuardVerdict = GuardAcceptance | GuardRejection;

interface GuardAcceptance {
  ok: true;
  detectedMime: AllowedMime;
  extension: string; // Canonical lowercase extension without dot (e.g. "png", "jpg")
  size: number;
  safeFilename?: string; // Trimmed filename when context.filename / File.name was provided
  meta: {
    width?: number;
    height?: number;
    pixels?: number;
    zipEntries?: number;
    zipUncompressedBytes?: number;
  };
  warnings: string[];
}

interface GuardRejection {
  ok: false;
  code: RejectionCode;
  message: string;
  detectedMime?: AllowedMime;
  details?: Record<string, unknown>;
}
```

### Rejection Codes

| Category        | Codes                                                                                                                                                               |
| :-------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Size & Type** | `EMPTY_FILE`, `FILE_TOO_SMALL`, `FILE_TOO_LARGE`, `UNSUPPORTED_TYPE`, `DISALLOWED_MIME`, `MIME_MISMATCH`, `EXTENSION_MISMATCH`, `UNSAFE_FILENAME`, `MALFORMED_FILE` |
| **Images**      | `IMAGE_DIMENSIONS_EXCEEDED`, `IMAGE_PIXEL_FLOOD`, `TRAILING_DATA_DETECTED`                                                                                          |
| **ZIP**         | `ZIP_TOO_MANY_ENTRIES`, `ZIP_UNCOMPRESSED_TOO_LARGE`, `ZIP_BOMB_RATIO`, `ZIP_PATH_TRAVERSAL`, `ZIP_ENCRYPTED_ENTRY`, `ZIP_NESTED_ARCHIVE`                           |
| **SVG**         | `SVG_ACTIVE_CONTENT`, `SVG_EXTERNAL_REFERENCE`, `SVG_DTD_DISALLOWED`                                                                                                |
| **PDF**         | `PDF_ACTIVE_CONTENT`                                                                                                                                                |

---

## Documentation & Project Links

- [Interactive Docs & Live Playground](https://szwedzik.github.io/blobguard/)
- Guides: [Next.js](https://szwedzik.github.io/blobguard/guide/nextjs-file-upload-validation), [Express + Multer](https://szwedzik.github.io/blobguard/guide/express-multer-file-validation), [Hono + Cloudflare Workers](https://szwedzik.github.io/blobguard/guide/hono-cloudflare-workers-uploads), [SVG XSS](https://szwedzik.github.io/blobguard/guide/svg-upload-xss), [zip bombs and Zip Slip](https://szwedzik.github.io/blobguard/guide/zip-bomb-zip-slip), [`file-type` vs `blobguard`](https://szwedzik.github.io/blobguard/guide/file-type-vs-blobguard)
- [Runnable examples](https://github.com/szwedzik/blobguard/tree/main/examples) for Express, Next.js and Hono on Cloudflare Workers
- [Security Policy (`SECURITY.md`)](./SECURITY.md)
- [Changelog (`CHANGELOG.md`)](./CHANGELOG.md)
- [Issue Tracker](https://github.com/szwedzik/blobguard/issues)
- [Contributing (`CONTRIBUTING.md`)](./CONTRIBUTING.md) and [Code of Conduct](./CODE_OF_CONDUCT.md)
- [Architecture](./ARCHITECTURE.md), [Assurance Case](./ASSURANCE_CASE.md), [Governance](./GOVERNANCE.md) and [Roadmap](./ROADMAP.md)

---

## License

[MIT](./LICENSE)
