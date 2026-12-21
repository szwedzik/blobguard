---
layout: home

hero:
  name: blobguard
  text: Pre-flight security for untrusted file uploads
  tagline: Zero-dependency, universal TypeScript validator that inspects raw bytes before files reach image decoders, archive extractors, PDF renderers, or object storage.
  image:
    src: /logo.svg
    alt: blobguard shield logo
  actions:
    - theme: brand
      text: Get Started
      link: /guide/getting-started
    - theme: alt
      text: Live Playground
      link: /playground
    - theme: alt
      text: View on GitHub
      link: https://github.com/szwedzik/blobguard

features:
  - title: Zero Runtime Dependencies
    details: Every magic-byte sniffer, binary header parser, and token scanner is hand-written in TypeScript on Uint8Array and DataView.
  - title: Universal Runtime
    details: Runs identically in Node.js 18+, Bun, Deno, Cloudflare Workers, and browsers with zero node:* imports in the root entrypoint.
  - title: Fail-Closed & Bounded
    details: Rejects malformed headers, truncated files, ZIP64 sentinels, invalid UTF-8, and looping segments under strict iteration caps with zero backtracking regexes.
  - title: Pre-Read Size Gates
    details: inspectBlob checks blob.size before calling arrayBuffer(), and blobguard/node checks stat().size before opening files on disk.
  - title: Pooled Buffer Safe
    details: Every DataView wraps strictly (bytes.buffer, bytes.byteOffset, bytes.byteLength) so subarray slices and pooled Node Buffers stay isolated.
  - title: Full TypeScript & TSDoc
    details: Ships dual ESM/CJS builds with .d.ts/.d.cts declarations, named sub-policies, readonly allowlists, and discriminated verdict narrowing.
---

## Quick Example

```ts
import { createGuard } from "blobguard";

const avatarGuard = createGuard({
  maxBytes: 5 * 1024 * 1024, // 5 MiB
  allow: ["image/png", "image/jpeg", "image/webp"] as const,
  image: {
    maxWidth: 4096,
    maxHeight: 4096,
    maxPixels: 12_000_000,
    rejectTrailingData: true,
  },
});

const verdict = await avatarGuard.inspectBlob(file);

if (!verdict.ok) {
  return Response.json({ code: verdict.code, message: verdict.message }, { status: 422 });
}

// Safe to pass to sharp, R2, S3, or another downstream processor
console.log(verdict.detectedMime, verdict.meta.width, verdict.meta.height);
```

::: tip Keyboard Shortcuts
Press `Ctrl+K` (or `⌘K` on macOS) anywhere in these docs to open instant local search. Use the theme switch in the top bar to toggle Dark / Light mode.
:::
