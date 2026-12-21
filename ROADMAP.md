# Roadmap

High-level direction for `blobguard` on the path from `0.x` to `1.0`. This reflects intent rather
than promises — priorities may shift with user feedback and security findings. Proposals are welcome
as GitHub issues.

## At a Glance

| Milestone   | Focus                                                                                    | Status  |
| :---------- | :--------------------------------------------------------------------------------------- | :------ |
| `0.1 – 0.2` | Core pipeline, PNG/JPEG/WebP/GIF, ZIP, SVG, PDF, Node helper, security hardening         | Shipped |
| `0.3`       | Office documents, JPEG EXIF/GPS & metadata, safe serving helpers, GIF frame cap          | Planned |
| `0.4`       | Modern mobile image formats (AVIF, HEIC / HEIF)                                          | Planned |
| `0.5`       | Streaming inspection, SHA-256 hashing, SSRF-safe URLs & pluggable cloud storage adapters | Planned |
| `1.0`       | API freeze, expanded fuzzing & long-term SemVer stability                                | Planned |

## `0.3` — Office Documents, Metadata & Serving Helpers

- **Safe storage & serving helpers:** generate UUID-based storage keys and hardened download headers (including strict sandboxing for SVGs) so apps never store untrusted filenames or risk MIME-sniffing XSS.
- **Office documents (`.docx`, `.xlsx`, `.pptx`):** detect macros, ActiveX controls, and embedded OLE objects alongside all existing ZIP checks — with zero decompression.
- **Opt-in deep archive & PDF checks:** add optional deflate size verification (`verifyUncompressedSizes` via Web `DecompressionStream`) for ZIPs that lie about declared sizes, and opt-in blocking of compressed PDF object streams.
- **Image metadata & dimension hardening:** detect JPEG EXIF/GPS tags (warn or reject), screen textual metadata (PNG `tEXt`/`zTXt`/`iTXt`, JPEG `COM`/`APP1`, GIF comments) for active script markers, and support minimum image dimensions (`minWidth` / `minHeight`).
- **GIF animation-bomb & filename tightening:** add an explicit frame-count cap for tiny multi-thousand-frame GIFs, plus reject raw trailing spaces and URL-encoded traversal/null tokens.

## `0.4` — Modern Mobile Formats (AVIF & HEIC)

- **AVIF & HEIC / HEIF support:** parse container headers safely from scratch to identify real brands and enforce width, height, and pixel-flood limits on modern phone photos.
- **Custom format extension point:** allow apps to register lightweight magic-byte matchers for extra formats (such as MP4 or CSV) under a single guard.

## `0.5` — Streams, Hashing & Cloud Storage Adapters

- **Bounded stream inspection:** validate `ReadableStream` uploads and cancel immediately the moment incoming bytes exceed your size limit.
- **Optional SHA-256 hashing:** compute a Web Crypto digest during inspection for deduplication, blocklists, or forensic logging.
- **SSRF-safe URL inspection:** inspect presigned, SAS, and signed URLs over `fetch` with HTTPS enforcement, optional host allowlists, redirect blocking, timeouts, and streaming byte caps.
- **Pluggable cloud adapter (`blobguard/cloud`):** a zero-dependency quarantine → inspect → promote/delete wrapper where you plug in your existing client for AWS S3, Azure Blob Storage, Google Cloud Storage, Cloudflare R2, or any S3-compatible store.

## `1.0` — API Stability & Assurance

- **SemVer freeze:** lock the public API, policy schema, and rejection codes after gathering `0.x` feedback.
- **Continuous assurance:** expand structure-aware fuzzing for every new parser, maintain coverage targets, and keep OpenSSF Best Practices, Scorecard, and npm provenance current.

## Always

- Fix reported vulnerabilities first, following [SECURITY.md](./SECURITY.md).
- Stay strictly zero-dependency with a universal root entrypoint.
- Keep every parser bounded, fail-closed, and documented alongside the [docs site](https://szwedzik.github.io/blobguard-docs/).

## Out of Scope

- Antivirus or malware signature scanning (pair with ClamAV / EDR).
- Image decoding, resizing, or EXIF stripping (belongs in `sharp`).
- HTML, SVG, or PDF sanitization and rewriting (belongs in `DOMPurify` or a dedicated sanitizer).
- Archive/stream decompression, bundled cloud SDKs, or UI framework components.
