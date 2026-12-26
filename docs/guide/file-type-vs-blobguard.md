---
title: "file-type vs blobguard"
description: "file-type identifies many file formats from magic bytes. blobguard validates seven common upload formats for attacks. An honest comparison and when to use each."
---

# `file-type` vs `blobguard`

They answer different questions:

- [`file-type`](https://github.com/sindresorhus/file-type): **what format does this look like?**
- `blobguard`: **is this one of the formats I allow, and is it safe to pass on?**

## Comparison

Checked against `file-type` 22.4.0 in December 2026.

| | `file-type` | `blobguard` |
| :--- | :--- | :--- |
| Formats | A very wide range, including video, audio, fonts and Office files | 7: PNG, JPEG, WebP, GIF, SVG, PDF, ZIP |
| Goal | Detect the type | Detect the type, then accept or reject the file |
| SVG | Through the `@file-type/xml` plugin | Built in, with script and external reference checks |
| Image pixel limits | No | Yes |
| Zip bomb and Zip Slip checks | No | Yes, from the archive's headers |
| Active PDF content | No | Yes, except inside compressed object streams |
| Filename and declared MIME checks | No | Yes |
| Reads | Can detect from the start of a file or a stream | Needs the complete file |
| Module format | ESM only | ESM and CommonJS |
| Node.js | 22+ | 18+ |
| Runtime dependencies | 4 | 0 |
| Maturity | Established and very widely used | New, version 0.x |

## Why detection alone is not enough

`file-type`'s own README calls its result "a best-effort hint" that does not guarantee the file is valid. That is the right scope for a detector, but it matters for uploads: a PNG header declaring 65535×65535 pixels is still detected as `image/png`, and decoding it could need about 17 GB of memory.

```ts
import { createGuard } from "blobguard";

const guard = createGuard({
  maxBytes: 5 * 1024 * 1024,
  allow: ["image/png"] as const,
});

export function check(bytes: Uint8Array) {
  const verdict = guard.inspect(bytes);
  return verdict.ok ? verdict.detectedMime : verdict.code; // "IMAGE_PIXEL_FLOOD"
}
```

## Which should you use?

**Use `file-type`** if you need to identify many formats, handle video, audio or Office files, or detect a type from a stream.

**Use `blobguard`** if strangers upload images, SVGs, PDFs or ZIPs and you need to decide whether to accept them.

**Use both** if you accept a wide range: route the seven supported formats through `blobguard`, and handle the rest with `file-type` plus checks specific to each format.

Neither is an antivirus. See the [security model](/guide/security-model) for what else you need.
