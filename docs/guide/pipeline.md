---
description: "The six fail-closed stages every blobguard inspection runs: pre-read size gate, byte size, filename hygiene, magic-byte sniffing, MIME allowlist and format inspection."
---

# Fail-Closed Pipeline

Every call to `inspect()`, `inspectBlob()`, or `inspectFilePath()` runs these six stages in strict order and stops on the first failure.

| Stage | Check | What Happens | Rejection Codes |
| :--- | :--- | :--- | :--- |
| **1** | **Pre-read size gate** | `inspectBlob` checks `blob.size` before calling `arrayBuffer()`; `inspectFilePath` opens the file without following symlinks and checks `fstat().size` on the open handle before allocating a buffer. | `EMPTY_FILE`, `FILE_TOO_SMALL`, `FILE_TOO_LARGE` |
| **2** | **Byte size gate** | Re-checks actual `bytes.byteLength` so a spoofed `Blob.size` cannot bypass limits. | `EMPTY_FILE`, `FILE_TOO_SMALL`, `FILE_TOO_LARGE` |
| **3** | **Filename hygiene** | Checks length, null bytes, ASCII/C1 controls, Unicode BiDi controls/marks, lone surrogates, path separators, `:`, `..`, trailing dots, Windows device names, and dangerous double extensions. | `UNSAFE_FILENAME` |
| **4** | **Magic-byte sniffing** | Detects the true MIME type strictly from bytes. Never trusts `Content-Type` or filename extensions. | `UNSUPPORTED_TYPE` |
| **5** | **Allowlist & consistency** | Checks `policy.allow`, compares normalized `declaredMime`, and verifies the filename extension belongs to the canonical set for the detected MIME. | `DISALLOWED_MIME`, `MIME_MISMATCH`, `EXTENSION_MISMATCH` |
| **6** | **Format inspector** | Runs the bounded binary or token scanner for the detected MIME type. | `MALFORMED_FILE` + format-specific codes |

## Stage Details

### Filename Hygiene

When `context.filename` (or `File.name`) is provided, `blobguard`:

- Rejects filenames longer than `filename.maxLength` (default `255`).
- Rejects null bytes (`\0`), C0/C1 control characters, `DEL` (`0x7F`), Unicode BiDi overrides/isolates (`U+202A–U+202E`, `U+2066–U+2069`), BiDi marks (`LRM`, `RLM`, `ALM`), and lone UTF-16 surrogates.
- Rejects `/` and `\`, any `..` sequence, empty/whitespace-only names, and trailing `.` (which Windows silently strips).
- Rejects `:` (Windows drive prefixes and NTFS alternate data streams such as `shell.php::$DATA`).
- Rejects Windows device names as the part before the first `.`, case-insensitively: `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9` (so `CON.png` and `nul.tar.gz` fail; `CONTRACT.png` passes).
- When `filename.blockDoubleExtensions` is `true` (default), rejects dangerous inner extensions such as `.php.jpg`, `.exe.png`, `.html.pdf`, or `.js.svg`, including IIS-style `shell.php;.jpg`. Harmless names like `report.final.v2.pdf` pass.
- Returns the trimmed name in `verdict.safeFilename`.

### MIME Normalization & Aliases

When `strictMimeMatch` is `true` (default), `declaredMime` is lowercased, trimmed, stripped of `;params` (such as `; charset=binary`), and normalized for common aliases:

| Declared alias | Normalized to |
| :--- | :--- |
| `image/jpg`, `image/pjpeg` | `image/jpeg` |
| `application/x-zip-compressed`, `application/x-zip` | `application/zip` |

Empty or whitespace-only `declaredMime` strings are ignored (common when browsers cannot guess a file's MIME). A value with only parameters, such as `; charset=utf-8`, is a `MIME_MISMATCH`.

### Pooled `Buffer` & `subarray()` Safety

Every binary reader receives a `DataView` constructed strictly via:

```ts
new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
```

Small Node.js `Buffer` instances are sliced from a shared 8 KiB pool. Scoping `DataView` explicitly to `[byteOffset, byteOffset + byteLength)` guarantees `blobguard` never reads bytes outside the caller's slice.
