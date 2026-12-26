## Summary

<!-- What does this PR change and why? Link issues with "Fixes #123". -->

## Type of change

<!-- Tick at least one. The PR title must be a Conventional Commit header such as
"fix(zip): reject overlapping entries": it becomes the squash commit on main and groups the change in the release notes. -->

- [ ] `fix`: bug or security fix (patch release)
- [ ] `feat`: new capability (minor release)
- [ ] Breaking change (`!` after the type in the title)
- [ ] `docs` / `test` / `refactor` / `perf` / `build` / `ci` / `chore` / `style`

## Security impact

<!-- Does this change what blobguard accepts or rejects, add parsing surface, or touch CI/release?
Describe the threat and how it is handled. Write "None" if nothing applies. -->

## Checklist

<!-- Every box must be ticked; the "PR title & template" check fails otherwise. -->

- [ ] `npm run typecheck`, `npm test`, `npm run format:check`, `npm run build` and `npm run verify` pass locally
- [ ] New functionality and bug fixes have tests using synthetic fixtures from `test/fixtures.ts` (no real malware or large binaries)
- [ ] No runtime dependencies added, and nothing reachable from `src/index.ts` imports `node:*` or uses `Buffer`
- [ ] New parser loops use `LoopGuard`, and no backtracking regexes run on untrusted input
- [ ] Public behavior changes are reflected in `README.md` and the docs site (`docs/`, updated after the release), or there are none
