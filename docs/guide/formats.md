---
description: "How blobguard validates PNG, APNG, JPEG, WebP, GIF, ZIP, SVG and PDF uploads: pixel floods, zip bombs, Zip Slip, SVG script and XXE, and active PDF content."
---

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

All four image inspectors enforce `image.maxPixels` **before** `image.maxWidth` and `image.maxHeight`, so extreme pixel floods like `65535×65535` always report `IMAGE_PIXEL_FLOOD`. The `width * height` product is compared exactly (BigInt), so it cannot round past the limit.

Animated images (APNG, animated WebP, multi-frame GIF) also get a cumulative budget: all frames together may total at most `16 × image.maxPixels` pixels, otherwise `IMAGE_PIXEL_FLOOD`. The factor is fixed, not a policy option.

### PNG (`image/png`)
- Validates the 8-byte signature and requires the first chunk to be `IHDR` with length `13`.
- Rejects zero dimensions and dimensions above `2^31 - 1`.
- Walks chunk headers under a hard cap (`2048` chunks), validating chunk type bytes, checking for duplicate `IHDR`, requiring at least one `IDAT`, and requiring an empty `IEND`.
- Checks every APNG `fcTL` frame: exact 26-byte length, per-frame dimension/pixel caps, and the cumulative animation budget.
- Emits a warning (or rejects with `TRAILING_DATA_DETECTED` when `rejectTrailingData: true`) for bytes after `IEND` (catches PNG+ZIP/PHP polyglots).

### JPEG (`image/jpeg`)
- Walks markers starting at offset `2` under a hard cap (`4096` markers).
- Handles `0xFF` fill bytes and standalone markers (`RST0–RST7`, `TEM`).
- Rejects zero-length segments, segments with length `< 2`, endless `0xFF` runs, unexpected second `SOI`, and truncated headers with `MALFORMED_FILE`.
- Extracts dimensions from all `SOFn` frame markers (baseline `SOF0`, extended `SOF1`, progressive `SOF2`, and lossless/arithmetic variants).
- Always walks the whole file through `EOI` (`0xFFD9`), scanning entropy-coded data (properly skipping stuffed `0xFF00` and restart markers). A file with no `SOS` scan before `EOI`, or with no `EOI` at all, fails with `MALFORMED_FILE`.
- Bytes after `EOI` produce a warning, or `TRAILING_DATA_DETECTED` when `rejectTrailingData: true`.

### WebP (`image/webp`)
- Validates `RIFF` container length and supports `VP8 ` (lossy), `VP8L` (lossless), and `VP8X` (extended 24-bit canvas).
- Walks every top-level chunk under a hard cap (`2048` chunks) and enforces dimension/pixel limits on nested bitstreams and `ANMF` animation frames — not just the `VP8X` header.
- Walks the sub-chunks inside each `ANMF` frame: every frame must contain a bitstream that fits inside the frame's declared size. A `VP8X` file must contain at least one `VP8 `, `VP8L` or `ANMF` chunk.
- Applies the cumulative animation budget across `ANMF` frames.
- Detects trailing bytes beyond the RIFF container.

::: tip Metadata payloads
Image inspectors validate structure, dimensions, and trailing bytes — they do not strip or rewrite metadata chunks (`tEXt`, `zTXt`, `iTXt`, `COM`, `EXIF`). Re-encoding accepted raster images (for example with `sharp`) is the only complete defense against payloads hidden inside metadata.
:::

### GIF (`image/gif`)
- Validates `GIF87a` / `GIF89a` header and logical screen dimensions.
- Walks extensions, data sub-blocks, and image descriptors under a hard cap (`65536` blocks) through the `0x3B` trailer, enforcing per-frame dimensions as well as the logical screen, and the cumulative animation budget across frames.
- Requires at least one image frame and detects trailing bytes after the trailer.

## ZIP Archives (`application/zip`)

::: tip Zero decompression
`blobguard` **never** decompresses any ZIP entry. All checks run on the End-of-Central-Directory (EOCD) record, the Central Directory and the Local File Headers.
:::

- Searches the final `min(size, 65557)` bytes for an EOCD whose comment length ends cleanly at EOF. More than one candidate EOCD is ambiguous (different tools would read different archives) and fails with `MALFORMED_FILE`.
- Requires the Central Directory to end exactly where the EOCD starts.
- Fails closed (`MALFORMED_FILE`) on missing EOCD, out-of-bounds Central Directory offsets, multi-disk archives, empty filenames, and every form of ZIP64: `0xFFFF` / `0xFFFFFFFF` sentinels, the ZIP64 extended-information extra field (`0x0001`), and a ZIP64 EOCD locator.
- Cross-checks every Central Directory entry against its Local File Header: signature, flags, compression method, filename bytes, and sizes (honouring data descriptors) must match, and the entry data must lie before the Central Directory. A mismatch is `MALFORMED_FILE`, since extractors that trust the local header would otherwise unpack something different from what was checked.
- Rejects local file headers that no Central Directory entry points to (hidden entries) with `MALFORMED_FILE`.
- Checks entry count (`ZIP_TOO_MANY_ENTRIES`), total declared uncompressed size (`ZIP_UNCOMPRESSED_TOO_LARGE`), and compression ratios for payloads above 4 KiB (`ZIP_BOMB_RATIO`): per entry, aggregate, and total uncompressed size against the real archive size, so forged compressed sizes cannot hide a bomb. Entries declaring `compressedSize === 0` with `uncompressedSize > 0` are always rejected. Because `blobguard` never decompresses, these checks validate **declared** header sizes — downstream extractors must still enforce a hard cap on bytes actually written.
- Rejects entries whose data overlaps another entry's (overlapping-file "Fifield" bombs) with `ZIP_BOMB_RATIO`.
- Blocks encrypted entries (flag bits 0/6 and WinZip AES method 99 → `ZIP_ENCRYPTED_ENTRY`).
- Blocks Zip Slip paths (`..` segments, leading `/` or `\`, Windows drive prefixes like `C:`, null bytes → `ZIP_PATH_TRAVERSAL`). The same checks apply to the Info-ZIP Unicode Path extra field (`0x7075`), which many extractors use instead of the plain name.
- Blocks symbolic-link entries (`ZIP_PATH_TRAVERSAL`), detected from the Unix mode bits whatever host system the entry claims, since common extractors create the link regardless. Extracting a symlink and then a file through it escapes the target directory.
- Blocks nested archives ending in `.zip`, `.tar`, `.gz`, `.tgz`, `.rar`, `.7z`, `.jar`, or `.apk` (`ZIP_NESTED_ARCHIVE`), including names padded with trailing `/`, `\`, `.` or whitespace such as `inner.zip.` or `inner.zip/`.

## SVG (`image/svg+xml`)

- Decodes with `new TextDecoder("utf-8", { fatal: true })`; invalid UTF-8 or null bytes fail closed with `MALFORMED_FILE`.
- Uses a linear, single-pass XML/HTML token and attribute scanner with zero backtracking regexes:
  - Decodes numeric entities (including long leading-zero hex and semicolon-less forms) and named entities (including `&colon;`, `&sol;`, `&semi;`, `&comma;`, `&period;`) before URI checks and before splitting SMIL `;` value lists.
  - Pre-processes CSS the way browsers tokenize it: normalizes newlines, strips comments outside strings and unquoted `url(...)` tokens, decodes `\XXXXXX` backslash escapes, and follows string and bad-url tokens, before checking `url(...)`, `image-set(...)` and `@import`. Every `<style>` element is scanned as one block, including text split across CDATA sections (entities are decoded in text but, as in browsers, not inside CDATA).
  - Blocks `<!DOCTYPE>` and `<!ENTITY>` declarations (`SVG_DTD_DISALLOWED`).
  - Rejects markup that HTML and XML parsers read differently, because an SVG that is inlined into HTML is parsed as HTML (`MALFORMED_FILE`): comments containing `--`, ending in `-`, or starting `<!-->` / `<!--->`; processing instructions containing `>`; `<!` declarations other than `DOCTYPE`/`ENTITY`; CDATA that is not written exactly `<![CDATA[` or appears before the `<svg>` root.
  - Blocks active elements (`<script>`, `<foreignObject>`, `<iframe>`, `<embed>`, `<object>`, `<applet>`, `<base>`, `<meta>`, `<link>`, `<handler>`, `<listener>`), XSLT (`<xsl:stylesheet>`, `<xsl:transform>`, any XSLT namespace declaration, and any `<?xml-stylesheet?>` whose `type` is not `text/css`), `on*` event attributes, SMIL animations targeting `on*`/active URIs, `javascript:` and `vbscript:` URIs, and every `data:` URI except `data:image/png`, `data:image/jpeg`, `data:image/jpg`, `data:image/webp` and `data:image/gif` (`SVG_ACTIVE_CONTENT`).
  - Blocks every external reference: any URI scheme (`http:`, `https:`, `ftp:`, `file:`, `mailto:`, …) and scheme-relative `//` or `\\` references, in `href`, `xlink:href`, `src`, `srcset`, `poster`, `action`, `formaction`, `ping`, `background`, `codebase`, SMIL `values`/`from`/`to`/`by`, CSS `url()`, `image-set()`, `@import`, and `<?xml-stylesheet?>` (`SVG_EXTERNAL_REFERENCE`). Fragment (`#id`) and relative references, inert raster `data:` images, and XML namespace declarations (`xmlns`) remain allowed.

::: tip Keep `maxBytes` tight for SVG
`inspect()` runs synchronously on the caller's thread. Real-world icons and illustrations are rarely over a few hundred KiB — setting a tight `maxBytes` (e.g. 1–2 MiB) keeps worst-case CPU time predictable on untrusted input.
:::

## PDF (`application/pdf`)

- Requires a valid `%PDF-X.Y` header starting within the first 1024 bytes and a `%%EOF` trailer within the last 2048 bytes (otherwise `MALFORMED_FILE`).
- Runs a linear, case-sensitive PDF name-token scanner that normalizes `#XX` hex escapes (e.g., `/J#61vaScript` → `/JavaScript`, `/#4A#53` → `/JS`).
- Blocks `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/EmbeddedFiles`, `/EF`, `/RichMedia`, `/XFA`, `/SubmitForm`, `/GoToR`, `/GoToE`, `/ImportData`, `/Rendition`, `/Sound`, `/Movie`, `/Named`, and `/Encrypt` (`PDF_ACTIVE_CONTENT`).

::: warning Compressed object streams
The scan reads raw bytes and does not decompress. Names inside compressed PDF 1.5+ `/ObjStm` object streams are not seen. If that matters, rewrite PDFs with a downstream sanitizer.
:::
