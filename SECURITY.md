# Security Policy

## Supported Versions

| Version | Supported |
| :------ | :-------- |
| `0.2.x` | Yes       |
| `< 0.2` | No        |

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Instead, report suspected vulnerabilities privately through GitHub Security Advisories:

- **https://github.com/szwedzik/blobguard/security/advisories/new**

Please include:

1. A concise description of the issue and potential impact.
2. Minimal synthetic reproduction bytes (hex/base64 or a short generator snippet) — please do not attach live malware.
3. The `blobguard` version, runtime (Node/Bun/Deno/Workers/browser), and `GuardPolicy` configuration used.

You can expect an initial acknowledgment within 72 hours, followed by triage and a coordinated fix/release timeline once confirmed.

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
