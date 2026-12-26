---
description: "blobguard's security invariants, non-goals, defense-in-depth checklist, supply-chain guarantees and how to report a vulnerability."
---

# Security Model & Non-Goals

`blobguard` is designed as a fast, deterministic pre-flight defense layer before untrusted bytes reach heavier parsers or storage.

## Mandatory Invariants

Every pull request and release is verified automatically by `npm run typecheck`, `npm test`, and `npm run verify`:

1. **Zero runtime dependencies** — `package.json` contains no `dependencies` block.
2. **Universal isolation** — `tsconfig.universal.json` compiles all non-Node sources with `types: []`, and `scripts/verify-dist.mjs` confirms zero `node:`, `import`, `require(`, or `Buffer` identifier references in `dist/index.js` and `dist/index.cjs`.
3. **Pooled buffer safety** — `scripts/verify-dist.mjs` verifies that `src/` contains exactly one `new DataView(...)` call, written as `new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)`.
4. **Bounded loops** — every chunk, segment, record and token walk advances through `LoopGuard` (hard iteration cap and forced forward progress); character scans are single linear passes over the input.
5. **No ReDoS** — zero backtracking regular expressions execute against untrusted file bytes.
6. **Fail closed** — malformed headers, truncated buffers, invalid UTF-8, ZIP64 structures, inconsistent or ambiguous ZIP headers, missing end markers, and unexpected parser exceptions return `MALFORMED_FILE`.
7. **One interpretation** — where parsers can disagree about a file (two EOCD records, Central Directory vs. Local File Header, entries hidden from the Central Directory, `--` inside SVG comments), `blobguard` rejects it instead of picking one reading.

## Non-Goals

- **Not an antivirus or malware signature engine.** Pair `blobguard` with ClamAV or EDR scanning when accepting general user documents or archives.
- **No decompression.** Active PDF tokens compressed inside `/ObjStm` streams and compressed ZIP payloads are not decompressed.
- **No symlink following.** `inspectFilePath` refuses symbolic links instead of resolving them; resolve trusted links yourself before calling it.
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

## Supply Chain

- npm releases are published from GitHub Actions with [provenance attestations](https://docs.npmjs.com/generating-provenance-statements), so you can check which commit and workflow built a version (`npm audit signatures`).
- Every pull request runs CI on Node.js 22 and 24, a dependency review, and a check that the PR follows the template; third-party GitHub Actions are pinned to commit SHAs.
- The repository is scored weekly by [OpenSSF Scorecard](https://securityscorecards.dev/viewer/?uri=github.com/szwedzik/blobguard) and tracks [OpenSSF Best Practices](https://www.bestpractices.dev/projects/18469).

## Project Documentation

- [`ARCHITECTURE.md`](https://github.com/szwedzik/blobguard/blob/main/ARCHITECTURE.md) — module layout and design boundaries
- [`ASSURANCE_CASE.md`](https://github.com/szwedzik/blobguard/blob/main/ASSURANCE_CASE.md) — threat claims, evidence, and verification mapping
- [`GOVERNANCE.md`](https://github.com/szwedzik/blobguard/blob/main/GOVERNANCE.md) — maintainership and decision-making
- [`ROADMAP.md`](https://github.com/szwedzik/blobguard/blob/main/ROADMAP.md) — planned work and release direction
