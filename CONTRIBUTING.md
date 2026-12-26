# Contributing to blobguard

Everyone taking part follows the [Code of Conduct](./CODE_OF_CONDUCT.md). See
[ARCHITECTURE.md](./ARCHITECTURE.md) for how the code is organized and
[GOVERNANCE.md](./GOVERNANCE.md) for how decisions are made.

## Setup

```sh
npm install
npm run hooks:install   # enables the Conventional Commits commit-msg hook
```

## Verify before opening a PR

```sh
npm run typecheck
npm test                # or `npm run test:coverage`, as CI runs it (fails below 90% statements / 80% branches)
npm run format:check    # `npm run format` fixes formatting
npm run build
npm run verify          # bundle isolation, TSDoc and ESM/CJS load checks
npm run bench           # optional: run when changing parsers or scanners
```

## Rules

- **Zero runtime dependencies.** `dependencies` stays empty; dev tooling is limited to the
  allowlist in `scripts/verify-dist.mjs`.
- **Universal root entry.** Nothing reachable from `src/index.ts` may import `node:*` or use
  `Buffer`. Node-only code lives in `src/node.ts` (`blobguard/node`).
- **Bounded parsers.** Every binary or text parser loop uses `LoopGuard` (hard iteration cap +
  strict forward progress), reads go through the bounds-checked helpers in `src/bytes.ts`, and
  no backtracking regexes run on untrusted input.
- **Readable code.** Full JSDoc (`@param`, `@returns`, `@throws`) on every function, named
  constants instead of magic numbers, descriptive names, and hard maintainability caps enforced by
  `npm run verify` (`<= 500` lines per `src/` code file excluding `src/types.ts`, `<= 90` lines
  per function).
- **Fast hot paths.** Avoid per-byte or per-attribute allocations in scan loops, prefer native
  `indexOf` over byte-by-byte JS loops, and benchmark parser changes with `npm run bench`.
- **Tests with every change.** New functionality and every bug fix come with tests in `test/`
  that fail without the change. CI runs the whole suite, including the property-based fuzz tests
  in `test/fuzz.test.ts`, on every push and pull request.
- **Synthetic fixtures only.** Test inputs are built byte-by-byte in `test/fixtures.ts`. Never
  commit real malware, real exploit samples or large binaries.

## Commit messages

Commits follow [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<optional scope>)<optional !>: <subject>
```

Types: `feat`, `fix`, `refactor`, `docs`, `test`, `chore`, `ci`, `perf`, `build`, `style`,
`revert`. Example: `fix(zip): reject overlapping entries`.

## Releasing

Pushing to `main` never publishes, and the version only changes when you change it:

1. Open a PR titled `chore(release): vX.Y.Z` that sets the version
   (`npm version patch --no-git-tag-version`, or `minor`/`major` when a release needs it)
   and adds a `## [X.Y.Z]` entry to `CHANGELOG.md`. Merge it once checks pass.
2. Run **Actions → Release to npm → Run workflow** on `main`.

The workflow refuses to run if that version is already on npm or missing from `CHANGELOG.md`.
It tests and builds, publishes to npm with provenance, pushes the `vX.Y.Z` tag and creates a
GitHub Release whose notes `scripts/release-notes.mjs` groups by commit type.

## Issues

Open an issue with one of the [templates](https://github.com/szwedzik/blobguard/issues/new/choose).
Report vulnerabilities privately as described in [SECURITY.md](./SECURITY.md), and ask questions in
[Discussions](https://github.com/szwedzik/blobguard/discussions/categories/q-a).

## Pull requests

Open PRs against `main`. They are squash-merged, so the **PR title becomes the commit on `main`**
and must be a Conventional Commit header too: it groups the change in the release notes.

The description must use `.github/pull_request_template.md`. The **PR title & template** check
(`scripts/check-pr.mjs`) fails the PR when the title is not a Conventional Commit header, a
template section is missing, **Summary** or **Security impact** is empty, no **Type of change**
box is ticked, or any **Checklist** box is unticked. Edit the description and the check re-runs.

Every PR also runs CI on Node 22 and 24, and **Dependency review**, which fails when a PR adds a
dependency with a known vulnerability.

`main` is protected by the **Protect main** ruleset: nobody pushes to it directly, every change
needs a PR with resolved review threads and passing **verify (22)**, **verify (24)**,
**Dependency review** and **PR title & template** checks, and CodeQL must report no high-severity
alerts. Only squash merges are allowed, and force pushes and deletion are blocked. Nobody can
bypass these rules, admins included. No approval is required while there is a sole maintainer, who
cannot approve their own PR; require one again when a second maintainer joins. Release tags (`v*`)
cannot be moved or deleted.

Changes to public behavior (accepted/rejected inputs, policy options, rejection codes) must also
update `README.md` and the documentation site in [`docs/`](./docs/README.md).

The site documents the **latest published** release and deploys on every merge to `main` that touches
`docs/`. Put docs for unreleased behavior in the follow-up PR that bumps `blobguard` in
`docs/package.json` after the release, not in the feature PR.
