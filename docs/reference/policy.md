---
description: "Every blobguard GuardPolicy option with its type and default: size limits, MIME allowlist, filename, image, ZIP, SVG and PDF policies."
---

# Policy Options

All policy options passed to `createGuard(policy)` are optional except `maxBytes` and `allow`. Every sub-policy interface is exported for reuse.

## Top-Level `GuardPolicy`

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `maxBytes` | `number` | *Required* | Maximum accepted file size in bytes (finite, `> 0`). |
| `minBytes` | `number` | `1` | Minimum accepted file size in bytes (finite, `>= 0`, `<= maxBytes`). |
| `allow` | `readonly AllowedMime[]` | *Required* | Non-empty allowlist of permitted MIME types. Accepts `as const` arrays. |
| `strictMimeMatch` | `boolean` | `true` | Reject mismatches between normalized `declaredMime` and detected MIME. |
| `strictExtensionMatch` | `boolean` | `true` | Reject mismatches between filename extension and canonical extensions for the detected MIME. |
| `filename` | `FilenamePolicy` | `{}` | Filename hygiene configuration. |
| `image` | `ImagePolicy` | `{}` | PNG, JPEG, WebP, and GIF inspector configuration. |
| `zip` | `ZipPolicy` | `{}` | ZIP inspector configuration. |
| `svg` | `SvgPolicy` | `{}` | SVG inspector configuration. |
| `pdf` | `PdfPolicy` | `{}` | PDF inspector configuration. |

## `FilenamePolicy`

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `blockDoubleExtensions` | `boolean` | `true` | Reject dangerous inner extensions before the final extension (e.g., `.php.jpg`, `.exe.png`, `.html.pdf`, `.js.svg`). |
| `maxLength` | `number` | `255` | Maximum filename length in UTF-16 code units (positive integer). |

## `ImagePolicy`

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `maxWidth` | `number` | `8192` | Maximum width in pixels (finite, `> 0`). |
| `maxHeight` | `number` | `8192` | Maximum height in pixels (finite, `> 0`). |
| `maxPixels` | `number` | `25_000_000` | Maximum `width * height` per image or animation frame. Checked before width/height so floods report `IMAGE_PIXEL_FLOOD`. Frames of an animated GIF, APNG or WebP may total at most `16 × maxPixels`. |
| `rejectTrailingData` | `boolean` | `false` | Reject bytes after `IEND` / `EOI` / RIFF end / GIF trailer with `TRAILING_DATA_DETECTED` instead of warning. |

## `ZipPolicy`

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `maxEntries` | `number` | `500` | Maximum Central Directory entries (positive integer). |
| `maxUncompressedBytes` | `number` | `52_428_800` | Maximum total **declared** uncompressed size in bytes (50 MiB); extractors must still cap actual output. |
| `maxCompressionRatio` | `number` | `100` | Maximum **declared** `uncompressed / compressed` ratio (per entry, aggregate, and against the real archive size when `> 4096` uncompressed bytes); overlapping entries (Fifield bombs) are also rejected. |
| `blockPathTraversal` | `boolean` | `true` | Block `..` segments, leading `/` or `\`, Windows drive prefixes, and null bytes (in the entry name and the Info-ZIP Unicode Path field), plus symbolic-link entries (whatever host system the entry claims). |
| `blockEncrypted` | `boolean` | `true` | Block encrypted flag bits 0/6 and WinZip AES method 99. |
| `blockNestedArchives` | `boolean` | `true` | Block nested `.zip`, `.tar`, `.gz`, `.tgz`, `.rar`, `.7z`, `.jar`, and `.apk` entries, ignoring trailing `/`, `\`, `.`, or whitespace padding. |

## `SvgPolicy`

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `rejectActiveContent` | `boolean` | `true` | Block active elements, XSLT (including any non-CSS `<?xml-stylesheet?>`), `on*` handlers, SMIL script animations, `javascript:` / `vbscript:` URIs, and `data:` URIs other than PNG, JPEG, WebP or GIF images. |
| `rejectExternalReferences` | `boolean` | `true` | Block any URI scheme (`http:`, `https:`, `file:`, `mailto:`, …) and scheme-relative `//` references in URI attributes, SMIL values, `srcset`, CSS `url()`, `image-set()`, `@import`, and `<?xml-stylesheet?>`. Fragment (`#id`) and relative references stay allowed. |
| `rejectDtd` | `boolean` | `true` | Block `<!DOCTYPE>` and `<!ENTITY>` declarations. |

## `PdfPolicy`

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `rejectActiveContent` | `boolean` | `true` | Block `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile(s)`, `/EF`, `/RichMedia`, `/XFA`, `/SubmitForm`, `/GoToR`, `/GoToE`, `/ImportData`, `/Rendition`, `/Sound`, `/Movie`, `/Named`, and `/Encrypt` (including `#XX` hex-escaped forms). |
