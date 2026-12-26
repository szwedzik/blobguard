---
description: "Try blobguard in your browser: drop a file or pick a synthetic attack fixture (pixel flood, Zip Slip, SVG XSS, PDF JavaScript) and see the verdict. Files never leave your device."
---

# Live Playground

Test `blobguard` directly in your browser. Every check runs locally with the published [`blobguard` npm package](https://www.npmjs.com/package/blobguard) — **zero files leave your device**.

<ClientOnly>
  <Playground />
</ClientOnly>

## Built-In Synthetic Fixtures

| Fixture | What it tests | Expected verdict |
| :--- | :--- | :--- |
| **Valid 16×16 PNG** | Valid PNG signature, `IHDR`, `IDAT`, `IEND`, matching MIME & extension | `ok: true` (`image/png`) |
| **65535×65535 PNG flood** | Decompression bomb in a tiny synthetic PNG | `IMAGE_PIXEL_FLOOD` |
| **Zip Slip `../../.env`** | Central Directory entry containing parent-directory traversal | `ZIP_PATH_TRAVERSAL` |
| **SVG entity XSS** | HTML hex-entity-encoded `&#x6a;avascript:` URI inside `<a href>` | `SVG_ACTIVE_CONTENT` |
| **PDF `/J#61vaScript`** | PDF `#XX` hex-escape obfuscation inside a name token | `PDF_ACTIVE_CONTENT` |
| **Double ext `.php.jpg`** | Valid PNG bytes disguised with a dangerous inner extension | `UNSAFE_FILENAME` |

::: tip Try toggling policies
Toggle `zip.blockPathTraversal`, `svg.rejectActiveContent`, or `pdf.rejectActiveContent` above to see how each verdict responds in real time.
:::
