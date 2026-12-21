# Rejection Codes

All 22 machine-readable `RejectionCode` values returned when `verdict.ok === false`, along with suggested HTTP status codes for API handlers.

## Pipeline & General

| Code | Stage | Trigger | Suggested HTTP |
| :--- | :--- | :--- | :---: |
| `EMPTY_FILE` | 1–2 | Payload or pre-read size is `0` bytes. | `400` |
| `FILE_TOO_SMALL` | 1–2 | Size is smaller than `minBytes`. | `400` |
| `FILE_TOO_LARGE` | 1–2 | Size exceeds `maxBytes`. | `413` |
| `UNSAFE_FILENAME` | 3 | Traversal, path separator, control/BiDi char, lone surrogate, trailing dot, length overflow, or double extension. | `400` |
| `UNSUPPORTED_TYPE` | 4 | Bytes do not match any of the 7 supported magic-byte signatures. | `415` |
| `DISALLOWED_MIME` | 5 | Detected MIME is supported by `blobguard` but absent from `policy.allow`. | `415` |
| `MIME_MISMATCH` | 5 | Normalized `declaredMime` disagrees with the sniffed MIME type. | `422` |
| `EXTENSION_MISMATCH` | 5 | Filename extension is not canonical for the sniffed MIME type. | `422` |
| `MALFORMED_FILE` | 6 | Truncated header, invalid UTF-8, ZIP64 sentinel, corrupt structure, concurrent disk growth, or loop cap exceeded. | `422` |

## Images (PNG, JPEG, WebP, GIF)

| Code | Trigger | Suggested HTTP |
| :--- | :--- | :---: |
| `IMAGE_PIXEL_FLOOD` | Image or frame `width * height` exceeds `image.maxPixels`. | `422` |
| `IMAGE_DIMENSIONS_EXCEEDED` | Image or frame width/height exceeds `image.maxWidth` or `image.maxHeight`. | `422` |
| `TRAILING_DATA_DETECTED` | Bytes remain after the format end marker when `image.rejectTrailingData` is `true`. | `422` |

## ZIP Archives

| Code | Trigger | Suggested HTTP |
| :--- | :--- | :---: |
| `ZIP_TOO_MANY_ENTRIES` | Central Directory declares more than `zip.maxEntries` entries. | `422` |
| `ZIP_UNCOMPRESSED_TOO_LARGE` | Total declared uncompressed size exceeds `zip.maxUncompressedBytes`. | `422` |
| `ZIP_BOMB_RATIO` | Zero compressed size with positive payload, or compression ratio above `zip.maxCompressionRatio`. | `422` |
| `ZIP_PATH_TRAVERSAL` | Entry name contains `..`, leading `/` or `\`, Windows drive prefix, or null byte. | `422` |
| `ZIP_ENCRYPTED_ENTRY` | Entry sets encryption flag bit 0/6 or uses WinZip AES method 99. | `422` |
| `ZIP_NESTED_ARCHIVE` | Entry ends in `.zip`, `.tar`, `.gz`, `.tgz`, `.rar`, `.7z`, `.jar`, or `.apk`. | `422` |

## SVG

| Code | Trigger | Suggested HTTP |
| :--- | :--- | :---: |
| `SVG_ACTIVE_CONTENT` | Active element, `on*` attribute, SMIL script animation, or active URI scheme (`javascript:`, `vbscript:`, `data:text/html`). | `422` |
| `SVG_EXTERNAL_REFERENCE` | External `http:`, `https:`, or `//` reference in attributes, CSS `url()`, `@import`, or `<?xml-stylesheet?>`. | `422` |
| `SVG_DTD_DISALLOWED` | `<!DOCTYPE>` or `<!ENTITY>` declaration found in SVG. | `422` |

## PDF

| Code | Trigger | Suggested HTTP |
| :--- | :--- | :---: |
| `PDF_ACTIVE_CONTENT` | Dangerous PDF name token (raw or `#XX` hex-escaped) detected. | `422` |
