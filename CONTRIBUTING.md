# Contributing to blobguard

## Setup

```sh
npm install
npm run hooks:install   # enables the Conventional Commits commit-msg hook
```

## Verify before opening a PR

```sh
npm run typecheck
npm test
npm run format:check    # `npm run format` fixes formatting
npm run build
npm run verify          # bundle isolation, TSDoc and ESM/CJS load checks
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
  constants instead of magic numbers, descriptive names.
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

Pushing to `main` never publishes. When `main` holds everything that should ship:

1. Add the release to `CHANGELOG.md` and push it.
2. Run **Actions → Release to npm → Run workflow** (on `main`).

The workflow tests and builds, bumps `package.json`, publishes to npm with provenance, then
pushes a `chore(release): vX.Y.Z` commit, a tag and a GitHub Release whose notes
`scripts/release-notes.mjs` groups by commit type.

The bump defaults to **patch**; choose **minor** or **major** yourself when a release needs it.
With **auto** the version comes from every commit since the last release tag: a `!` after
any type (or a `BREAKING CHANGE:` footer) is a major bump (minor while the version is `0.x`),
any `feat` is a minor bump, and otherwise it is a patch.

## Pull requests

Open PRs against `main`. They are squash-merged, so the **PR title becomes the commit on `main`**
and must be a Conventional Commit header too: it decides the release bump.

The description must use `.github/pull_request_template.md`. The **PR title & template** check
(`scripts/check-pr.mjs`) fails the PR when the title is not a Conventional Commit header, a
template section is missing, **Summary** or **Security impact** is empty, no **Type of change**
box is ticked, or any **Checklist** box is unticked. Edit the description and the check re-runs.

Every PR also runs CI on Node 22 and 24, and **Dependency review**, which fails when a PR adds a
dependency with a known vulnerability.

Changes to public behavior (accepted/rejected inputs, policy options, rejection codes) must also
update `README.md` and the documentation site in the `blobguard-docs` repository.
