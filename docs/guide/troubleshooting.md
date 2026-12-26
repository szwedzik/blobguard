---
title: "Troubleshooting rejected uploads"
description: "Why blobguard rejects a legitimate file and what to change: phone photos, HEIC, Motion Photos, .jfif files, SVG doctypes, interactive PDFs, ZIP64 and Office files."
---

# Troubleshooting Rejected Uploads

Log `verdict.code`, `verdict.message` and `verdict.details`. Together they usually name the exact cause:

```ts
import { createGuard } from "blobguard";

const guard = createGuard({ maxBytes: 5 * 1024 * 1024, allow: ["image/png", "image/jpeg"] });

export function check(bytes: Uint8Array, filename: string) {
  const verdict = guard.inspect(bytes, { filename });
  if (!verdict.ok) {
    // IMAGE_PIXEL_FLOOD { width: 8064, height: 6048, pixels: 48771072, maxPixels: 25000000 }
    console.warn(verdict.code, verdict.message, verdict.details);
  }
  return verdict.ok;
}
```

Use `code` in your application logic. `message` and `details` are for logs, and can contain text from the uploaded file.

## Images

### Phone photos fail with `IMAGE_PIXEL_FLOOD`

A 12-megapixel phone photo is usually 4032×3024, which is 12,192,768 pixels, so a limit of exactly 12 million rejects it. Use at least `16_000_000` for these photos.

The default limit is 25 million, so 48-megapixel photos (8064×6048) are rejected. Raise `image.maxPixels` to `50_000_000` only if your server has the memory: decoded, one such image takes about 195 MB as RGBA.

### Phone photos fail with `TRAILING_DATA_DETECTED`

Some cameras store extra data after the end of the JPEG, such as the video in a Motion Photo. With `image.rejectTrailingData: true` these files are rejected. Leave it at `false` (the default) to accept them with an entry in `verdict.warnings`, then re-encode the image to drop the extra bytes.

### HEIC and AVIF fail with `UNSUPPORTED_TYPE`

`blobguard` does not support these formats. Convert them to JPEG or WebP before uploading, or handle them separately.

### `EXTENSION_MISMATCH` on a valid image

The extension does not match the content, for example a PNG renamed to `photo.jpg`. JPEGs must end in `.jpg` or `.jpeg`, so `.jfif` is rejected too. Set `strictExtensionMatch: false` to ignore extensions. The type is still detected from the bytes, and `verdict.extension` gives you the correct one.

## `MIME_MISMATCH` on a valid file

Some clients send `application/octet-stream` for every file. Leave out `declaredMime`, or set `strictMimeMatch: false`. An empty value is already ignored.

## SVG files from design tools

Exports that start with `<!DOCTYPE svg …>` fail with `SVG_DTD_DISALLOWED`. Export a plain or optimized SVG instead. `SVG_EXTERNAL_REFERENCE` means the file links to another address, such as a hosted font or image: embed it or remove it.

## Ordinary PDFs fail with `PDF_ACTIVE_CONTENT`

The check is strict by design. It rejects password-protected files (`/Encrypt`), some interactive forms, files with attachments, and files with an `/OpenAction`, which is sometimes only used to choose the first page. `details.token` shows what was found.

If you need to accept these, set `pdf: { rejectActiveContent: false }`. This turns off the whole active content check, so only do it if you never open the files in a privileged viewer and you serve them as downloads from a separate domain.

## ZIP and Office files

- **`MALFORMED_FILE` on a ZIP that opens normally:** it may use ZIP64, which is always rejected. Some tools write ZIP64 records even for small archives, so turn that option off when creating the file.
- **`.docx`, `.xlsx` and `.pptx`:** these are not supported types. They look like ZIPs, but fail with `EXTENSION_MISMATCH` when you pass the filename.

## Test your upload route

You don't need real malware. A text file renamed to `.png` is enough to test the rejection path:

```ts
import { createGuard } from "blobguard";
import { expect, test } from "vitest";

const guard = createGuard({ maxBytes: 1024, allow: ["image/png"] });

test("rejects a disguised script", () => {
  const bytes = new TextEncoder().encode("<?php echo 1;");
  const verdict = guard.inspect(bytes, { filename: "photo.png" });

  expect(verdict).toMatchObject({
    ok: false,
    code: "UNSUPPORTED_TYPE",
    details: { suspected: "php" },
  });
});
```

## Still stuck?

If a normal file is rejected and nothing here explains it, [open an issue](https://github.com/szwedzik/blobguard/issues) with the code, message and details. If a dangerous file is **accepted**, [report it privately](https://github.com/szwedzik/blobguard/security/advisories/new) instead.
