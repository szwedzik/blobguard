# Changelog

All notable changes to `blobguard` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.2] - 2026-12-26

No API or behavior changes.

### Added

- **How-to guides:** Next.js, Express with Multer, Hono on Cloudflare Workers, SVG XSS, zip bombs and Zip Slip, and a comparison with `file-type`.
- **Troubleshooting guide:** Why legitimate files get rejected (phone photos, HEIC, design-tool SVGs, interactive PDFs, ZIP64) and what to change.
- **Runnable examples:** Express, Next.js and Hono apps in `examples/`.

### Changed

- **Documentation moved:** The docs site now lives in `docs/` and is served from <https://szwedzik.github.io/blobguard/>. TSDoc links point to the new address, and old links redirect.
- **npm metadata:** Clearer package description and more search keywords.

### Fixed

- **Example pixel limits:** README and docs examples used `maxPixels: 12_000_000`, which rejects standard 4032×3024 phone photos. They now use `16_000_000`.

## [0.2.1] - 2026-12-21

### Added

- **Disguised-upload hints on `UNSUPPORTED_TYPE`:** High-signal signatures (`"php"`, `"html"`, `"script"`, `"pe-executable"`, `"elf-executable"`) are now attached to `verdict.details.suspected` to improve rejection logs and user messages.
- **Reproducible benchmark suite:** Added `npm run bench` (`scripts/bench.mjs`) measuring throughput across minimal and multi-megabyte PNG, JPEG, WebP, GIF, PDF, SVG, and ZIP fixtures (asserting `ok: true` on each fixture).
- **Automated maintainability checks:** Added `CHECK_6_MAINTAINABILITY` to `npm run verify` enforcing `<= 500` lines per `src/` code file (excluding `src/types.ts`) and `<= 90` lines per top-level function.

### Changed

- **Maintainability refactor (zero API changes):** Split `src/inspectors/svg.ts` into `src/inspectors/svg/{entities,uri,css,attributes}.ts`, split `src/inspectors/zip.ts` into `src/inspectors/zip/{names,local}.ts`, extracted policy validation into `src/policy.ts`, and extracted focused helpers across `gif.ts`, `png.ts`, `webp.ts`, and `pdf.ts`.
- **Documentation & caveats:** Rewrote `ROADMAP.md` and clarified in `README.md` and TSDoc (`ZipPolicy`, `GuardRejection.details`) that ZIP bomb limits inspect declared header sizes and that raster metadata should be re-encoded (e.g. with `sharp`).

### Fixed

- **GIF polyglot rejection code:** Truncated or disguised headers like `GIF89a;<?php ... ?>` now fail with `MALFORMED_FILE` instead of `IMAGE_PIXEL_FLOOD` by deferring dimension/pixel checks until a valid image descriptor and `0x3B` trailer are parsed.

### Performance

- **SVG:** Switched `decodeEntities` to `indexOf("&")` with lazy slice flushing, added CSS fast paths, and removed per-attribute closure allocation and unnecessary entity decoding in `checkAttribute`.
- **PDF:** Replaced the byte-by-byte loop with `bytes.indexOf(0x2F)` plus a derived `DANGEROUS_FIRST_BYTES` lookup table (~4.4× faster on a 5 MB binary PDF stream).
- **JPEG:** Replaced the byte-by-byte loop in `skipEntropyData` with native `bytes.indexOf(0xFF)` (~2.6× faster on a 5 MB entropy scan).

## [0.2.0] - 2026-12-21

Stricter defaults: some uploads that 0.1.x accepted are now rejected (listed under **Changed**).

### Security

- **ZIP:** Central Directory entries must match their Local File Headers (flags, method, name, sizes, data descriptors); hidden local entries, overlapping entry data (Fifield bombs), ambiguous or misplaced EOCD records, every ZIP64 structure, and symbolic-link entries (from any host system) are rejected. The Info-ZIP Unicode Path field gets the same Zip Slip checks as the name, the compression ratio is also checked against the real archive size, and nested-archive names padded with `/`, `.` or spaces are caught.
- **SVG:** only raster `data:` images are allowed; any URI scheme or `//` reference counts as external (also in `srcset`, SMIL values, `image-set()`); XSLT is blocked (any non-CSS `<?xml-stylesheet?>`, `<xsl:*>` roots, XSLT namespace declarations); markup that HTML and XML parse differently (`<!-->` and `--` comments, `>` in processing instructions, unknown `<!` declarations, lowercase or misplaced CDATA) is rejected; the CSS scanner now follows string, `url()` and bad-url tokens like browsers do, and no longer decodes entities inside CDATA.
- **Images:** JPEG files are always walked through `EOI`; APNG `fcTL` and WebP `ANMF` frames are size-checked; animations may total at most `16 × maxPixels`; pixel counts are compared exactly.
- **PDF:** also blocks `/EmbeddedFiles`, `/EF`, `/GoToE`, `/ImportData`, `/Rendition`, `/Sound`, `/Movie`, `/Named` and `/Encrypt`.
- **`inspectFilePath`:** opens the file once without following symlinks or blocking on FIFOs, checks type and size on the open handle, and reads exactly that many bytes, so the path cannot be swapped between check and read.

### Changed

- Filenames containing `:` or a Windows device name (`CON.png`, `nul.tar.gz`) are rejected; `shell.php;.jpg` counts as a double extension.
- A `declaredMime` with only parameters (`; charset=utf-8`) is a `MIME_MISMATCH`.
- `inspectFilePath` throws for symbolic links instead of following them.
- SVG references with schemes such as `mailto:` or `about:` are rejected when `rejectExternalReferences` is on.

### Added

- Prettier formatting, a Conventional Commits `commit-msg` hook (`npm run hooks:install`), `CONTRIBUTING.md`, an enforced pull request template, dependency review, OpenSSF Scorecard, Dependabot, and SHA-pinned GitHub Actions.

## [0.1.1] - 2026-12-21

### Added

- **Rich IDE hover & TSDoc context:** Added 16 clickable `@see` documentation links across `AllowedMime`, `RejectionCode`, `GuardPolicy`, all 5 sub-policies, `GuardVerdict`, `GuardAcceptance`, `GuardRejection`, `UploadGuard`, `createGuard`, and `inspectFilePath`.
- **`verdict.ok` narrowing docs & examples:** Added grouped `RejectionCode` summaries, explicit `ok` discriminant narrowing documentation on `GuardAcceptance` / `GuardRejection`, and copy-pasteable `if (verdict.ok)` examples on `GuardVerdict`, `inspect`, `inspectBlob`, `createGuard`, and `inspectFilePath`.
- **Legacy TypeScript resolution fallback:** Added `typesVersions` mapping for `blobguard/node` so older `moduleResolution: "node"` (`node10`) projects resolve types cleanly.
- **Automated release pipeline:** Configured merge-to-`main` publishing via npm OIDC Trusted Publishing with Sigstore provenance attestation.

## [0.1.0] - 2026-12-21

Initial public release of `blobguard` — a zero-dependency, universal TypeScript pre-flight security validator for untrusted file uploads.

### Added

- **Universal core entrypoint (`blobguard`)** with zero runtime dependencies and zero `node:*` imports, compatible with Node.js, Bun, Deno, Cloudflare Workers, and browsers.
- **Node.js subpath (`blobguard/node`)** exporting `inspectFilePath`, enforcing `stat().size` before opening or reading files into memory with bounded TOCTOU retry handling.
- **Fail-closed 6-stage pipeline (`createGuard`)** with eager policy validation (`RangeError` / `TypeError`):
  1. Pre-read size gate (`inspectBlob` / `inspectFilePath`).
  2. Byte size gate (`EMPTY_FILE`, `FILE_TOO_SMALL`, `FILE_TOO_LARGE`).
  3. Filename hygiene (`UNSAFE_FILENAME`: control/BiDi characters, lone surrogates, path separators, `..`, trailing dots, length caps, dangerous double extensions).
  4. Magic-byte sniffing (`UNSUPPORTED_TYPE`).
  5. Allowlist, declared MIME (with parameter stripping and aliases), and canonical extension checks.
  6. Bounded format-specific inspectors.
- **Hand-written binary & token inspectors** (all `DataView` access strictly scoped to `(bytes.buffer, bytes.byteOffset, bytes.byteLength)` with `LoopGuard` iteration caps):
  - **PNG:** `IHDR` validation, pixel-flood and dimension limits, bounded chunk walk to `IEND`, optional trailing-data detection.
  - **JPEG:** bounded segment walk (blocks zero-length and looping segments), `SOFn` dimension & pixel-flood enforcement, optional entropy scan to `EOI` for trailing data.
  - **WebP:** `RIFF`/`WEBP` bounds, `VP8 `, `VP8L`, and `VP8X` headers, nested bitstream & `ANMF` frame dimension checks.
  - **GIF:** `GIF87a`/`GIF89a` logical screen & per-frame dimension checks, bounded block walk to trailer (`0x3B`).
  - **ZIP:** raw EOCD + Central Directory header parsing (never decompresses); blocks entry floods, total uncompressed overflow, per-entry and aggregate bomb ratios, Zip Slip traversal, encrypted entries, nested archives, and ZIP64 sentinels.
  - **SVG:** fatal UTF-8 decode and linear token/attribute scanner with HTML/XML entity decoding and CSS escape/comment normalization; blocks active elements, `on*` handlers, SMIL script animations, active URI schemes, `<!DOCTYPE>`/`<!ENTITY>` (XXE), and external `http:`/`https:`/`//` references.
  - **PDF:** `%PDF-X.Y` header (first 1024 bytes) and `%%EOF` trailer check, plus linear `#XX` hex-escape-aware scan blocking `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/RichMedia`, `/XFA`, `/SubmitForm`, and `/GoToR`.
- **Full TypeScript declarations** (`.d.ts` and `.d.cts`) with named sub-policy interfaces (`FilenamePolicy`, `ImagePolicy`, `ZipPolicy`, `SvgPolicy`, `PdfPolicy`), `readonly AllowedMime[]` support for `as const`, `GuardAcceptance` / `GuardRejection` narrowing types, and TSDoc documentation.
- **Static universal typecheck** (`tsconfig.universal.json`) ensuring zero Node globals leak into the universal bundle.
- **Verification & automation:** `scripts/verify-dist.mjs`, GitHub Actions CI (`ci.yml`), and GitHub Pages documentation site + live browser playground (`docs/`, deployed via `docs.yml`).
- **Documentation:** `README.md`, `SECURITY.md`, `CHANGELOG.md`, and interactive GitHub Pages site at `https://szwedzik.github.io/blobguard/`.
