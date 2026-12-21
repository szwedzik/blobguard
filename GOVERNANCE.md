# Governance

blobguard is a single-maintainer open source project released under the [MIT License](./LICENSE).

## Roles and responsibilities

| Role            | Who                                       | Responsibilities                                                                                                                                                                                                                                                                                                   |
| :-------------- | :---------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Maintainer**  | [@szwedzik](https://github.com/szwedzik)  | Owns the repository, the `blobguard` npm package and the [documentation site](https://szwedzik.github.io/blobguard-docs/). Reviews and merges pull requests, triages issues, handles vulnerability reports ([SECURITY.md](./SECURITY.md)), cuts releases and enforces the [Code of Conduct](./CODE_OF_CONDUCT.md). |
| **Contributor** | Anyone who opens an issue or pull request | Follows [CONTRIBUTING.md](./CONTRIBUTING.md) and the [Code of Conduct](./CODE_OF_CONDUCT.md).                                                                                                                                                                                                                      |
| **Reporter**    | Anyone who reports a vulnerability        | Reports privately as described in [SECURITY.md](./SECURITY.md) and allows time for a fix before disclosure.                                                                                                                                                                                                        |

## Decision making

Proposals are discussed in public GitHub issues and pull requests. The maintainer makes the final
decision, guided by the project's priorities in this order:

1. The security invariants in [CONTRIBUTING.md](./CONTRIBUTING.md#rules) and the
   [assurance case](./ASSURANCE_CASE.md) (fail closed, bounded parsers, zero runtime dependencies,
   universal root entry).
2. Backwards compatibility of the public API and rejection codes.
3. Simplicity and performance.

Every change to `main` goes through a pull request with passing required checks (see
[CONTRIBUTING.md](./CONTRIBUTING.md#pull-requests)). Releases are started manually by the
maintainer as described in [CONTRIBUTING.md](./CONTRIBUTING.md#releasing).

## Becoming a maintainer

Contributors with a record of high-quality, security-conscious contributions may be invited by the
maintainer to become a co-maintainer, first with write access and later with admin access. New
maintainers are listed in this file.

## Continuity

The project can continue within a week if the maintainer becomes unavailable:

- The maintainer has designated a **GitHub successor** for their account, who can take over the
  `blobguard` and `blobguard-docs` repositories if the maintainer can no longer act.
- npm releases are published only by the [release workflow](./.github/workflows/release.yml) through
  npm Trusted Publishing (OIDC) from this repository, so whoever controls the repository can publish
  new versions without the maintainer's npm credentials.
- The documentation site is hosted on GitHub Pages from the `blobguard-docs` repository; there are
  no separate domains, servers or secrets to hand over.
