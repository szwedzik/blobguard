# Security Policy

## Supported Versions

| Version | Supported |
| :------ | :-------- |
| `0.2.x` | Yes       |
| `< 0.2` | No        |

Security fixes are released as a new patch version of the latest supported line. To update, run
`npm install blobguard@latest` (or bump the version range in your `package.json`); breaking
changes are only made in a new minor version while blobguard is `0.x`, and are listed in
[CHANGELOG.md](./CHANGELOG.md).

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Instead, report suspected vulnerabilities privately through GitHub Security Advisories:

- **https://github.com/szwedzik/blobguard/security/advisories/new**

Please include:

1. A concise description of the issue and potential impact.
2. Minimal synthetic reproduction bytes (hex/base64 or a short generator snippet) — please do not attach live malware.
3. The `blobguard` version, runtime (Node/Bun/Deno/Workers/browser), and `GuardPolicy` configuration used.

You can expect an initial acknowledgment within 72 hours, followed by triage and a coordinated fix/release timeline once confirmed.

## Response Process

1. **Acknowledge** the report within 72 hours.
2. **Triage** it: reproduce with the supplied bytes, confirm impact and severity, and agree on a
   disclosure date with the reporter (normally within 90 days).
3. **Fix** it privately in the GitHub Security Advisory, with a regression test built from synthetic
   fixtures.
4. **Release** a patch version and publish the advisory, requesting a CVE when the issue affects
   users. The release notes list the fix under `Security`.
5. **Credit** the reporter in the advisory and the release notes, unless they ask to stay
   anonymous.

## Verifying Releases

Every release is built and published by the GitHub Actions
[release workflow](./.github/workflows/release.yml) with npm Trusted Publishing, and carries a
signed [npm provenance](https://docs.npmjs.com/generating-provenance-statements) attestation
(Sigstore) that links the package to the exact commit and workflow run that built it. To verify an
installed copy:

```sh
npm audit signatures
```

This checks the npm registry signature and the provenance attestation of every installed package,
including `blobguard`. The npm package page also shows the provenance details, and each release has
a protected `vX.Y.Z` git tag and a GitHub Release.

## Scope

We consider the following in-scope security issues for `blobguard`:

- **Parser denial of service:** infinite loops, uncapped iterations, excessive CPU/memory consumption (ReDoS, OOM), or uncaught exceptions on crafted inputs.
- **Pre-read bypasses:** cases where `inspectBlob` or `inspectFilePath` loads bytes into memory before checking size limits.
- **Detection or policy bypasses:** smuggling disallowed MIME types, pixel floods, Zip Slip / zip bombs, active SVG script/XXE/external-reference payloads, or active PDF tokens past default strict policies.
- **Pooled `Buffer` / view escapes:** reading outside a `Uint8Array` view's `[byteOffset, byteOffset + byteLength)` slice.

## Out of Scope

- General malware/virus detection (signatures inside arbitrary file payloads).
- Active PDF tokens compressed inside `/ObjStm` streams (`blobguard` does not perform zlib decompression; see [README.md](./README.md#non-goals--defense-in-depth)).
- Downstream decoder bugs, XSS when serving untrusted files from the same origin, or insecure archive extraction when `blobguard` policies are weakened or bypassed by the caller.
