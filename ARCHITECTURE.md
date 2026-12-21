# Architecture

blobguard is a synchronous, allocation-light validator: it reads untrusted bytes once, never
decodes, decompresses or executes them, and returns an immutable verdict.

## Entry points

| Export                                     | Module         | Runtime                                 |
| :----------------------------------------- | :------------- | :-------------------------------------- |
| `createGuard()` → `inspect`, `inspectBlob` | `src/guard.ts` | Any (browser, Node, Bun, Deno, Workers) |
| `inspectFilePath()` (`blobguard/node`)     | `src/node.ts`  | Node.js only                            |
| Types, policy defaults, rejection codes    | `src/types.ts` | Any                                     |

`src/index.ts` is the universal root entry: nothing reachable from it may import `node:*` or use
`Buffer`. Node-specific file access lives only in `src/node.ts`, published as the separate
`blobguard/node` entry.

## Pipeline

`createGuard(policy)` resolves and freezes the policy once (`resolvePolicy`), then every call runs
six stages in order and stops at the first failure:

1. **Pre-read size gate** (`inspectBlob`, `inspectFilePath`): checks `Blob.size`, or `fstat()` on the
   already-open file handle, before any bytes are loaded.
2. **Byte size gate:** re-checks the real `byteLength`.
3. **Filename hygiene** (`src/filename.ts`): length, control/BiDi characters, separators, `..`,
   Windows device names, dangerous double extensions.
4. **Magic-byte sniffing** (`src/sniff.ts`): detects the real type from the bytes only.
5. **Allowlist and consistency:** `policy.allow`, normalized declared MIME, canonical extension.
6. **Format inspector** (`src/inspectors/`): one bounded scanner per format.

Any `MalformedError` from a parser becomes `MALFORMED_FILE`, and any other unexpected exception is
also turned into a rejection, so the pipeline fails closed. The verdict object is frozen.

## Modules

| Module                                                             | Responsibility                                                                                                                                                        |
| :----------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `src/bytes.ts`                                                     | `createSafeDataView` (the only `DataView` construction, respecting `byteOffset`/`byteLength` of pooled buffers), bounds-checked reads, `LoopGuard`, `MalformedError`. |
| `src/policy.ts`                                                    | Eager policy validation and freezing (`resolvePolicy` with one helper per section).                                                                                   |
| `src/sniff.ts`                                                     | Magic-byte detection for PNG, JPEG, GIF, WebP, ZIP, SVG and PDF, plus `detectSuspectedType` diagnostic hints.                                                         |
| `src/filename.ts`                                                  | Filename checks and the sanitized `safeFilename`.                                                                                                                     |
| `src/inspectors/image.ts`                                          | Shared dimension and pixel-budget checks.                                                                                                                             |
| `src/inspectors/png.ts`, `jpeg.ts`, `gif.ts`, `webp.ts`            | Chunk/segment/block walkers: structure, dimensions, animation frame budgets, trailing data.                                                                           |
| `src/inspectors/zip.ts` (+ `zip/{names,local}.ts`)                 | Central directory walk, entry name/extra/symlink rules, LFH cross-checks, overlap and orphan detection.                                                               |
| `src/inspectors/svg.ts` (+ `svg/{entities,uri,css,attributes}.ts`) | Linear XML/CSS tokenizer, entity decoder, URI classifier, attribute checks, DTD/XSLT and HTML/XML differential checks.                                                |
| `src/inspectors/pdf.ts`                                            | Token scan for active content (`/JavaScript`, `/OpenAction`, `/Launch`, …) and structure checks.                                                                      |

Every parser loop is bounded by a `LoopGuard` (hard iteration cap and strict forward progress), and
no regular expression with backtracking runs on untrusted input. Inside tight scan loops, prefer
native `indexOf` over byte-by-byte JS loops and avoid per-token or per-attribute allocations. To
keep the codebase readable for a solo maintainer, parsing helpers stay separate from policy checks,
and `scripts/verify-dist.mjs` enforces at most **500 lines per code file** (excluding `src/types.ts`)
and **90 lines per function**.

## Build and verification

- `tsdown` builds ESM and CommonJS bundles plus declarations for both entries into `dist/`; the
  build is reproducible (two clean builds are byte-identical).
- `scripts/verify-dist.mjs` checks zero runtime dependencies and the dev-dependency allowlist, that
  the root bundles contain no `node:*`/`require`/`Buffer`, complete TSDoc in the declarations, the
  single `DataView` invariant, and that both module formats load.
- Tests (`test/`) use synthetic fixtures built in `test/fixtures.ts`, plus property-based fuzz tests;
  CI enforces at least 90% statement and 80% branch coverage.
- `npm run bench` (`scripts/bench.mjs`) runs a reproducible throughput benchmark across all
  supported formats against the built `dist/` bundle.

See also the [assurance case](./ASSURANCE_CASE.md) and the
[pipeline guide](https://szwedzik.github.io/blobguard-docs/guide/pipeline).
