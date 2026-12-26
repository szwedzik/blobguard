---
title: "Detect zip bombs and Zip Slip in Node.js"
description: "Check ZIP uploads for zip bombs, Zip Slip path traversal, symlinks and nested archives in Node.js or TypeScript before extracting them, and extract them safely."
---

# Detect Zip Bombs and Zip Slip Before Extracting

Extracting a ZIP from a stranger has two classic risks:

- **Zip bomb:** a small archive expands until it fills your memory or disk. Some use overlapping entries, so the same compressed data is counted many times.
- **Zip Slip:** an entry named something like `../../app/server.js` is written outside the target folder and can overwrite your code. A symbolic link inside the archive can do the same.

## Check the archive first

```ts
import { createGuard } from "blobguard";
import { inspectFilePath } from "blobguard/node";

const zipGuard = createGuard({
  maxBytes: 20 * 1024 * 1024,
  allow: ["application/zip"] as const,
  zip: {
    maxEntries: 200,
    maxUncompressedBytes: 100 * 1024 * 1024,
    maxCompressionRatio: 100,
  },
});

export async function checkArchive(filePath: string) {
  const verdict = await inspectFilePath(zipGuard, filePath);
  if (!verdict.ok) throw new Error(`Archive rejected: ${verdict.code}`);
  return verdict.meta; // zipEntries, zipUncompressedBytes
}
```

| Attack | Rejection code |
| :--- | :--- |
| Very high compression ratio, or overlapping entries | `ZIP_BOMB_RATIO` |
| Too much declared output | `ZIP_UNCOMPRESSED_TOO_LARGE` |
| Too many files | `ZIP_TOO_MANY_ENTRIES` |
| `../`, absolute paths, drive letters, symbolic links | `ZIP_PATH_TRAVERSAL` |
| An archive inside the archive | `ZIP_NESTED_ARCHIVE` |
| Encrypted entries that scanners cannot read | `ZIP_ENCRYPTED_ENTRY` |

`blobguard` reads only the archive's headers and never decompresses it, so a bomb cannot go off during the check.

## Still extract defensively

Header sizes are claims made by whoever built the file, and they can be false. While extracting:

1. **Count the bytes you actually write** and stop at your limit.
2. **Check every destination path** yourself:

```ts
import path from "node:path";

export function safeDestination(root: string, entryName: string): string {
  const base = path.resolve(root);
  const target = path.resolve(base, entryName);
  if (!target.startsWith(base + path.sep)) {
    throw new Error(`Entry escapes the target folder: ${entryName}`);
  }
  return target;
}
```

3. **Extract into a new, empty folder** outside your application and public directories.
4. **Skip symbolic links.**

## What is not supported

ZIP64 archives are always rejected, as are archives whose headers disagree with each other. Office files such as `.docx` are ZIPs internally, but their extension does not match `application/zip`, so they are rejected when you pass a filename.

See [all ZIP checks](/guide/formats#zip-archives-application-zip) and the [ZIP policy options](/reference/policy#zippolicy).
