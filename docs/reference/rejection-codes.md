---
description: "All 22 blobguard RejectionCode values, what triggers each one, and the HTTP status code to return from an upload API."
---

# Rejection Codes

All 22 machine-readable `RejectionCode` values returned when `verdict.ok === false`, along with suggested HTTP status codes for API handlers. If a legitimate file is rejected, see [Troubleshooting](/guide/troubleshooting).

## Pipeline & General

| Code | Stage | Trigger | Suggested HTTP |
| :--- | :--- | :--- | :---: |
| `EMPTY_FILE` | 1–2 | Payload or pre-read size is `0` bytes. | `400` |
| `FILE_TOO_SMALL` | 1–2 | Size is smaller than `minBytes`. | `400` |
| `FILE_TOO_LARGE` | 1–2 | Size exceeds `maxBytes`. | `413` |
| `UNSAFE_FILENAME` | 3 | Traversal, path separator, `:` (drive or NTFS stream), control/BiDi char, lone surrogate, trailing dot, Windows device name (`CON`, `NUL`, `COM1`, …), length overflow, or double extension. | `400` |
| `UNSUPPORTED_TYPE` | 4 | Bytes do not match any of the 7 supported magic-byte signatures. High-signal disguised uploads include `details.suspected` (`"php"`, `"html"`, `"script"`, `"pe-executable"`, or `"elf-executable"`). | `415` |
| `DISALLOWED_MIME` | 5 | Detected MIME is supported by `blobguard` but absent from `policy.allow`. | `415` |
| `MIME_MISMATCH` | 5 | Normalized `declaredMime` disagrees with the sniffed MIME type (a declared value with only parameters, such as `; charset=utf-8`, counts as a mismatch). | `422` |
| `EXTENSION_MISMATCH` | 5 | Filename extension is not canonical for the sniffed MIME type. | `422` |
| `MALFORMED_FILE` | 6 | Truncated header, invalid UTF-8, any ZIP64 structure, inconsistent ZIP headers or hidden entries, ambiguous EOCD, SVG markup that HTML and XML parse differently, corrupt structure, file size changing during `inspectFilePath`, or loop cap exceeded. | `422` |

## Images (PNG, JPEG, WebP, GIF)

| Code | Trigger | Suggested HTTP |
| :--- | :--- | :---: |
| `IMAGE_PIXEL_FLOOD` | Image or frame `width * height` exceeds `image.maxPixels`, or animation frames total more than `16 × image.maxPixels`. | `422` |
| `IMAGE_DIMENSIONS_EXCEEDED` | Image or frame width/height exceeds `image.maxWidth` or `image.maxHeight`. | `422` |
| `TRAILING_DATA_DETECTED` | Bytes remain after the format end marker when `image.rejectTrailingData` is `true`. | `422` |

## ZIP Archives

| Code | Trigger | Suggested HTTP |
| :--- | :--- | :---: |
| `ZIP_TOO_MANY_ENTRIES` | Central Directory declares more than `zip.maxEntries` entries. | `422` |
| `ZIP_UNCOMPRESSED_TOO_LARGE` | Total declared uncompressed size exceeds `zip.maxUncompressedBytes`. | `422` |
| `ZIP_BOMB_RATIO` | Zero compressed size with positive payload, compression ratio above `zip.maxCompressionRatio` (per entry, aggregate, or against the real archive size), or entries whose data overlaps. | `422` |
| `ZIP_PATH_TRAVERSAL` | Entry name or Unicode Path field contains `..`, leading `/` or `\`, Windows drive prefix, or null byte; or the entry is a symbolic link. | `422` |
| `ZIP_ENCRYPTED_ENTRY` | Entry sets encryption flag bit 0/6 or uses WinZip AES method 99. | `422` |
| `ZIP_NESTED_ARCHIVE` | Entry ends in `.zip`, `.tar`, `.gz`, `.tgz`, `.rar`, `.7z`, `.jar`, or `.apk`, ignoring trailing `/`, `\`, `.` or whitespace. | `422` |

## SVG

| Code | Trigger | Suggested HTTP |
| :--- | :--- | :---: |
| `SVG_ACTIVE_CONTENT` | Active element, XSLT, `on*` attribute, SMIL script animation, `javascript:` / `vbscript:` URI, or a `data:` URI other than a PNG, JPEG, WebP or GIF image. | `422` |
| `SVG_EXTERNAL_REFERENCE` | Any URI scheme or scheme-relative `//` reference in URI attributes, SMIL values, `srcset`, CSS `url()`, `image-set()`, `@import`, or `<?xml-stylesheet?>`. | `422` |
| `SVG_DTD_DISALLOWED` | `<!DOCTYPE>` or `<!ENTITY>` declaration found in SVG. | `422` |

## PDF

| Code | Trigger | Suggested HTTP |
| :--- | :--- | :---: |
| `PDF_ACTIVE_CONTENT` | Dangerous PDF name token (raw or `#XX` hex-escaped) detected. | `422` |
