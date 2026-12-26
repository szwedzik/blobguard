---
description: "API reference for blobguard: createGuard, UploadGuard.inspect, inspectBlob, inspectFilePath, GuardVerdict, VerdictMeta and the exported TypeScript types."
---

# API & Types

`blobguard` exposes two entrypoints:

- **`blobguard`** — 100% universal (Node.js, Bun, Deno, Cloudflare Workers, browsers).
- **`blobguard/node`** — Node.js filesystem helper using `node:fs/promises`.

## `createGuard(policy)`

Root export from `blobguard`. Validates `policy` eagerly and returns an immutable `UploadGuard`.

```ts
function createGuard(policy: GuardPolicy): UploadGuard;
```

**Throws:**
- `RangeError` if `maxBytes <= 0`, `minBytes < 0`, `minBytes > maxBytes`, non-finite numbers are supplied, `allow` is empty, `allow` contains an unsupported MIME type, or a positive integer field is invalid.
- `TypeError` if `policy`, a policy section, or a boolean option has the wrong type.

## `UploadGuard`

```ts
interface UploadGuard {
  /**
   * Synchronously inspect raw bytes (`Uint8Array` or Node `Buffer`).
   * Throws TypeError if `bytes` is not a `Uint8Array`.
   */
  inspect(bytes: Uint8Array, context?: InspectContext): GuardVerdict;

  /**
   * Asynchronously inspect a Web `Blob` or `File`.
   * Checks `blob.size` BEFORE calling `blob.arrayBuffer()`.
   * Throws TypeError if `blob` is not a Blob-like object.
   */
  inspectBlob(blob: Blob, context?: InspectContext): Promise<GuardVerdict>;
}
```

When `inspectBlob` receives a `File`:
- `context.filename` defaults to `blob.name` (if non-empty and not explicitly overridden).
- `context.declaredMime` defaults to `blob.type` (if non-empty and not explicitly overridden).

## `inspectFilePath(guard, filePath, context?)`

Exported from `blobguard/node`. Opens the file once, read-only, refusing symbolic links (`O_NOFOLLOW`; an `lstat()` pre-check on Windows) and without blocking on FIFOs (`O_NONBLOCK`). Everything after that uses the open handle: `fstat()` rejects non-regular files and runs the size gate **before** any buffer is allocated, so the path cannot be swapped between the check and the read. It then reads exactly the reported size and probes for extra bytes. If the file changed size it retries once, then fails closed with `MALFORMED_FILE`.

```ts
function inspectFilePath(
  guard: UploadGuard,
  filePath: string,
  context?: InspectContext,
): Promise<GuardVerdict>;
```

**Throws:**
- `TypeError` if `guard` is not an `UploadGuard` or `filePath` is empty/non-string.
- `Error` if `filePath` does not exist, is a symbolic link, or is not a regular file (e.g., a directory, FIFO or device).

## `InspectContext`

```ts
interface InspectContext {
  filename?: string;
  declaredMime?: string;
}
```

## `GuardVerdict`

Discriminated union on `ok`:

```ts
type GuardVerdict = GuardAcceptance | GuardRejection;

interface GuardAcceptance {
  ok: true;
  detectedMime: AllowedMime;
  extension: string;       // Canonical lowercase extension without dot (e.g., "png", "jpg")
  size: number;            // Actual byte length
  safeFilename?: string;   // Trimmed filename when context.filename / File.name was provided
  meta: VerdictMeta;
  warnings: string[];      // e.g., trailing data when rejectTrailingData is false
}

interface GuardRejection {
  ok: false;
  code: RejectionCode;
  message: string;
  detectedMime?: AllowedMime;
  details?: Record<string, unknown>; // e.g., { suspected: "php" } on UNSUPPORTED_TYPE
}
```

## `VerdictMeta`

```ts
interface VerdictMeta {
  width?: number;
  height?: number;
  pixels?: number;
  zipEntries?: number;
  zipUncompressedBytes?: number;
}
```

## `AllowedMime`

```ts
type AllowedMime =
  | "image/png"
  | "image/jpeg"
  | "image/webp"
  | "image/gif"
  | "application/zip"
  | "image/svg+xml"
  | "application/pdf";
```

## Re-Exported Policy Types

Both `blobguard` and `blobguard/node` also re-export:

- `GuardPolicy`
- `FilenamePolicy`
- `ImagePolicy`
- `ZipPolicy`
- `SvgPolicy`
- `PdfPolicy`
- `RejectionCode`
