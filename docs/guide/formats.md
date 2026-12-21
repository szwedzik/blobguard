# Supported Formats

`blobguard` implements every format inspector from scratch in TypeScript using `Uint8Array` and `DataView` — no third-party image, XML, archive, or PDF parsers.

## Summary Matrix

| Format | MIME Type | Canonical Extensions | Magic Bytes |
| :--- | :--- | :--- | :--- |
| **PNG** | `image/png` | `.png` | `89 50 4E 47 0D 0A 1A 0A` |
| **JPEG** | `image/jpeg` | `.jpg`, `.jpeg` | `FF D8 FF` |
| **WebP** | `image/webp` | `.webp` | `RIFF` at 0 + `WEBP` at 8 |
| **GIF** | `image/gif` | `.gif` | `GIF87a` or `GIF89a` |
| **ZIP** | `application/zip` | `.zip` | `50 4B 03 04` or `50 4B 05 06` |
| **SVG** | `image/svg+xml` | `.svg` | Valid UTF-8 with `<svg` root |
| **PDF** | `application/pdf` | `.pdf` | `%PDF-` within first 1024 bytes |

## Binary Image Inspectors

All four image inspectors enforce `image.maxPixels` **before** `image.maxWidth` and `image.maxHeight`, so extreme pixel floods like `65535×65535` always report `IMAGE_PIXEL_FLOOD`.

### PNG (`image/png`)
- Validates the 8-byte signature and requires the first chunk to be `IHDR` with length `13`.
- Rejects zero dimensions and dimensions above `2^31 - 1`.
- Walks chunk headers under a hard cap (`2048` chunks), validating chunk type bytes, checking for duplicate `IHDR`, requiring at least one `IDAT`, and requiring an empty `IEND`.
- Emits a warning (or rejects with `TRAILING_DATA_DETECTED` when `rejectTrailingData: true`) for bytes after `IEND` (catches PNG+ZIP/PHP polyglots).

### JPEG (`image/jpeg`)
- Walks markers starting at offset `2` under a hard cap (`4096` markers).
- Handles `0xFF` fill bytes and standalone markers (`RST0–RST7`, `TEM`).
- Rejects zero-length segments, segments with length `< 2`, endless `0xFF` runs, unexpected second `SOI`, and truncated headers with `MALFORMED_FILE`.
- Extracts dimensions from all `SOFn` frame markers (baseline `SOF0`, extended `SOF1`, progressive `SOF2`, and lossless/arithmetic variants).
- When `rejectTrailingData: true`, scans entropy-coded data (properly skipping stuffed `0xFF00` and restart markers) through `EOI` (`0xFFD9`) and rejects trailing bytes.

### WebP (`image/webp`)
- Validates `RIFF` container length and supports `VP8 ` (lossy), `VP8L` (lossless), and `VP8X` (extended 24-bit canvas).
- Walks every top-level chunk under a hard cap (`2048` chunks) and enforces dimension/pixel limits on nested bitstreams and `ANMF` animation frames — not just the `VP8X` header.
- Detects trailing bytes beyond the RIFF container.

### GIF (`image/gif`)
- Validates `GIF87a` / `GIF89a` header and logical screen dimensions.
- Walks extensions, data sub-blocks, and image descriptors under a hard cap (`65536` blocks) through the `0x3B` trailer, enforcing per-frame dimensions as well as the logical screen.
- Requires at least one image frame and detects trailing bytes after the trailer.

## ZIP Archives (`application/zip`)

::: tip Zero decompression
`blobguard` **never** decompresses any ZIP entry. All checks run strictly on the End-of-Central-Directory (EOCD) and Central Directory headers.
:::

- Scans backward within the final `min(size, 65557)` bytes for an EOCD whose comment length ends cleanly at EOF.
- Fails closed (`MALFORMED_FILE`) on missing EOCD, out-of-bounds Central Directory offsets, multi-disk archives, invalid local file header signatures, empty filenames, or unsupported ZIP64 sentinels (`0xFFFF` / `0xFFFFFFFF`).
- Checks entry count (`ZIP_TOO_MANY_ENTRIES`), total declared uncompressed size (`ZIP_UNCOMPRESSED_TOO_LARGE`), and both per-entry and aggregate compression ratios for payloads above 4 KiB (`ZIP_BOMB_RATIO`). Entries declaring `compressedSize === 0` with `uncompressedSize > 0` are always rejected.
- Blocks encrypted entries (flag bits 0/6 and WinZip AES method 99 → `ZIP_ENCRYPTED_ENTRY`).
- Blocks Zip Slip paths (`..` segments, leading `/` or `\`, Windows drive prefixes like `C:`, null bytes → `ZIP_PATH_TRAVERSAL`).
- Blocks nested archives ending in `.zip`, `.tar`, `.gz`, `.tgz`, `.rar`, `.7z`, `.jar`, or `.apk` (`ZIP_NESTED_ARCHIVE`).

## SVG (`image/svg+xml`)

- Decodes with `new TextDecoder("utf-8", { fatal: true })`; invalid UTF-8 or null bytes fail closed with `MALFORMED_FILE`.
- Uses a linear, single-pass XML/HTML token and attribute scanner with zero backtracking regexes:
  - Decodes numeric entities (including long leading-zero hex and semicolon-less forms) and common named entities before URI checks and before splitting SMIL `;` value lists.
  - Strips CSS comments and decodes CSS `\XXXXXX` backslash escapes before checking `url(...)` and `@import`.
  - Blocks `<!DOCTYPE>` and `<!ENTITY>` declarations (`SVG_DTD_DISALLOWED`).
  - Blocks active elements (`<script>`, `<foreignObject>`, `<iframe>`, `<embed>`, `<object>`, `<applet>`, `<base>`, `<meta>`, `<link>`, `<handler>`, `<listener>`), `on*` event attributes, SMIL animations targeting `on*`/active URIs, and `javascript:`, `vbscript:`, or `data:text/html` URIs (`SVG_ACTIVE_CONTENT`).
  - Blocks `http:`, `https:`, and protocol-relative `//` references in `href`, `xlink:href`, `src`, CSS `url()`, `@import`, and `<?xml-stylesheet?>` (`SVG_EXTERNAL_REFERENCE`). XML namespace declarations (`xmlns`) remain allowed.

## PDF (`application/pdf`)

- Requires a valid `%PDF-X.Y` header starting within the first 1024 bytes and a `%%EOF` trailer within the last 2048 bytes (otherwise `MALFORMED_FILE`).
- Runs a linear, case-sensitive PDF name-token scanner that normalizes `#XX` hex escapes (e.g., `/J#61vaScript` → `/JavaScript`, `/#4A#53` → `/JS`).
- Blocks `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/RichMedia`, `/XFA`, `/SubmitForm`, and `/GoToR` (`PDF_ACTIVE_CONTENT`).
