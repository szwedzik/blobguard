# Roadmap

This is the plan for the next 12 months (through December 2027). It describes intent, not
promises; priorities can change with user feedback and security findings. Proposals are welcome as
GitHub issues.

## Always

- Fix reported vulnerabilities first, following [SECURITY.md](./SECURITY.md).
- Keep zero runtime dependencies and the universal root entry (no `node:*`, no `Buffer`).
- Keep every parser bounded (`LoopGuard`, bounds-checked reads, no backtracking regexes).
- Keep the [documentation site](https://szwedzik.github.io/blobguard-docs/) in sync with each
  release.

## Next 12 months

1. **Toward 1.0.** Collect feedback on the `0.x` API, policy options and rejection codes, then
   freeze them in a 1.0 release with Semantic Versioning guarantees.
2. **Parser hardening.** Grow the property-based fuzz tests (`test/fuzz.test.ts`) with more
   structure-aware mutations per format, and keep statement coverage above 90%.
3. **Format coverage.** Evaluate further upload formats that are common attack vectors (for example
   AVIF/HEIF images and Office Open XML documents); each would ship only with a bounded inspector,
   fuzz tests and documentation.
4. **Supply chain.** Keep the OpenSSF Best Practices badge and Scorecard results current, and
   keep releases published with npm provenance.

## Not planned

See [Non-Goals & Defense-in-Depth](./README.md#non-goals--defense-in-depth): blobguard will not
decompress streams, detect malware signatures, or decode images.
