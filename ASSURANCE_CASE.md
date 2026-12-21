# Assurance Case

This document argues why blobguard meets its security requirements. It covers the threat model,
trust boundaries, the secure design principles applied, and how common weaknesses are countered.
Known limits are listed in [Non-Goals & Defense-in-Depth](./README.md#non-goals--defense-in-depth).

## Security requirements

blobguard is used in front of image decoders, archive extractors, PDF renderers and object storage.
For every input it MUST:

1. Accept a file only if its real type (from its bytes) is allowed by the policy and consistent with
   the declared MIME type and extension.
2. Reject files that exceed size, dimension, pixel, frame, entry-count or ratio limits.
3. Reject active or dangerous content in allowed formats: SVG scripts, event handlers, external
   references, DTDs and XSLT; PDF active content; ZIP path traversal, symlinks, encrypted and nested
   archives.
4. Reject unsafe filenames when a filename is supplied.
5. Finish in bounded time and memory, and never throw on malformed input: return a rejection.

## Threat model

The attacker controls every byte of an uploaded file, its filename and its declared MIME type, and
can upload many files. Their goals:

- **Smuggle** a dangerous file past validation (for example HTML or script disguised as an image,
  an SVG with script, a PDF with JavaScript, a ZIP with `../` entries or symlinks).
- **Exhaust resources** downstream (pixel floods, decompression bombs) or in blobguard itself
  (infinite loops, ReDoS, huge allocations).
- **Exploit parser differentials:** craft a file that blobguard reads one way and a browser,
  decoder or extractor reads another way.
- **Abuse filenames** for path traversal, Windows device names, or misleading BiDi characters.

The developer who configures the policy and the runtime (JavaScript engine, Node.js) are trusted.
Supply-chain attacks against blobguard's own distribution are covered under
[Supply chain](#supply-chain).

## Trust boundaries

| Untrusted                                                                      | Trusted                                                                    |
| :----------------------------------------------------------------------------- | :------------------------------------------------------------------------- |
| File bytes, `Blob.size`, filename, declared MIME type, contents at a file path | The `GuardPolicy` passed to `createGuard()`, the runtime, blobguard's code |

All untrusted data enters through `inspect`, `inspectBlob` and `inspectFilePath`. Size claims such
as `Blob.size` are used only to reject early and are re-checked against the real byte length. The
policy is validated and frozen once by `resolvePolicy`, so it cannot change between checks.

## Secure design principles applied

- **Fail closed:** any unexpected exception, malformed structure or unknown type is a rejection;
  only a full pass of all six pipeline stages is an acceptance ([ARCHITECTURE.md](./ARCHITECTURE.md#pipeline)).
- **Allowlist, not denylist:** only MIME types in `policy.allow` can pass; types are detected from
  bytes, never from the declared MIME type or extension.
- **Economy of mechanism:** no decoding, decompression or execution; each format has one small,
  linear scanner.
- **Complete mediation:** every entry point runs the same pipeline; there is no fast path.
- **Least privilege and least dependency:** zero runtime dependencies; the root entry uses no
  Node.js APIs; `inspectFilePath` only opens and reads a regular file.
- **Secure defaults:** every active-content, external-reference, path-traversal, encryption and
  nested-archive check is on by default with conservative limits, and weakening one requires an
  explicit option. Only trailing data after an image's end marker is a warning by default
  (`rejectTrailingData: true` makes it a rejection).
- **Immutability:** resolved policies and verdicts are frozen.

## Common weaknesses countered

| Weakness                                      | Countermeasure                                                                                                                 |
| :-------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------- |
| CWE-434 Unrestricted upload of dangerous type | Magic-byte sniffing, allowlist, MIME and extension consistency                                                                 |
| CWE-22 Path traversal (Zip Slip, filenames)   | ZIP entry names and Unicode Path fields checked for `..`, absolute and drive paths; symlink entries rejected; filename hygiene |
| CWE-409 Decompression bomb                    | ZIP declared size, total size and ratio limits; no decompression                                                               |
| CWE-400/CWE-770 Resource exhaustion           | Size, dimension, pixel and frame budgets; pre-read size gate                                                                   |
| CWE-835 Infinite loop                         | `LoopGuard` with iteration caps and strict forward progress in every parser loop                                               |
| CWE-1333 ReDoS                                | No backtracking regular expressions on untrusted input                                                                         |
| CWE-125 Out-of-bounds read                    | All reads go through bounds-checked helpers on a `DataView` limited to the input view                                          |
| CWE-79 XSS via SVG                            | Scripts, event handlers, `javascript:` URLs, `foreignObject`, XSLT and HTML/XML parsing differentials rejected                 |
| CWE-611 XXE                                   | DTDs and entity declarations rejected                                                                                          |
| CWE-20 Improper input validation              | Structural validation of every supported format; malformed input is `MALFORMED_FILE`                                           |

## Verification

- 500+ tests built from synthetic fixtures, including a regression test for every security fix.
- Property-based fuzz tests (`test/fuzz.test.ts`) check that random and mutated inputs never crash
  and that accepted files still meet requirements 2–4.
- CI enforces at least 90% statement and 80% branch coverage, TypeScript strict mode, and the bundle
  invariants in `scripts/verify-dist.mjs`.
- CodeQL runs on every push and pull request; a ruleset blocks merging with high-severity alerts.
- Parser changes get a security review; findings are fixed with regression tests and listed in the
  `Security` sections of [CHANGELOG.md](./CHANGELOG.md) (for example the 0.2.0 review).

## Supply chain

- Zero runtime dependencies; dev dependencies are limited to an allowlist and checked with
  `npm audit signatures`, Dependabot (with a 7-day cooldown) and dependency review on pull requests.
- GitHub Actions are pinned to commit SHAs with least-privilege permissions; `main` and release tags
  are protected by rulesets.
- Releases are published only from GitHub Actions with npm Trusted Publishing and provenance; see
  [Verifying releases](./SECURITY.md#verifying-releases).
