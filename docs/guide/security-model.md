# Security Model & Non-Goals

`blobguard` is designed as a fast, deterministic pre-flight defense layer before untrusted bytes reach heavier parsers or storage.

## Mandatory Invariants

Every pull request and release is verified automatically by `npm run typecheck`, `npm test`, and `npm run verify`:

1. **Zero runtime dependencies** — `package.json` contains no `dependencies` block.
2. **Universal isolation** — `tsconfig.universal.json` compiles all non-Node sources with `types: []`, and `scripts/verify-dist.mjs` confirms zero `node:`, `import`, `require(`, or `Buffer` identifier references in `dist/index.js` and `dist/index.cjs`.
3. **Pooled buffer safety** — `scripts/verify-dist.mjs` verifies that `src/` contains exactly one `new DataView(...)` call, written as `new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)`.
4. **Bounded loops** — every binary parser loop advances strictly through `LoopGuard` with a hard iteration cap.
5. **No ReDoS** — zero backtracking regular expressions execute against untrusted file bytes.
6. **Fail closed** — malformed headers, truncated buffers, invalid UTF-8, ZIP64 sentinels, missing end markers, and unexpected parser exceptions return `MALFORMED_FILE`.

## Non-Goals

- **Not an antivirus or malware signature engine.** Pair `blobguard` with ClamAV or EDR scanning when accepting general user documents or archives.
- **No decompression in v0.1.** Active PDF tokens compressed inside `/ObjStm` streams and compressed ZIP payloads are not decompressed.
- **Read-only inspection.** `blobguard` never mutates, strips metadata from, sanitizes, or re-encodes files.

## Defense-in-Depth Checklist

Even when `blobguard` returns `ok: true`, continue to:

- Store uploaded files under generated keys (never directly under user-supplied filenames).
- Serve untrusted uploads from a separate origin/domain with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.
- Apply a strict `Content-Security-Policy` if rendering SVG or PDF content.
- Re-encode accepted raster images downstream (for example with `sharp`) to strip metadata and guarantee clean pixel output.
- Enforce safe target-path containment when extracting ZIP archives.

## Reporting Vulnerabilities

Please report security issues privately via [GitHub Security Advisories](https://github.com/szwedzik/blobguard/security/advisories/new). See [`SECURITY.md`](https://github.com/szwedzik/blobguard/blob/main/SECURITY.md) for scope and response timelines.
