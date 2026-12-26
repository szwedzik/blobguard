---
title: "Prevent XSS in SVG uploads"
description: "SVG files can run JavaScript. See how SVG upload XSS works, why blocking script tags is not enough, and how to reject unsafe SVGs and serve the rest safely."
---

# Prevent XSS in SVG Uploads

An SVG is an XML document, not just a picture. When someone opens it directly from your domain, or you inline it in a page, its scripts can run with access to your site.

```xml
<svg xmlns="http://www.w3.org/2000/svg" onload="alert(document.domain)">
  <circle r="10" />
</svg>
```

## When does an SVG run scripts?

| How the SVG is used | Scripts run? |
| :--- | :--- |
| `<img src="logo.svg">` or CSS `background-image` | No |
| Opened directly by URL | Yes |
| `<iframe>`, `<object>` or `<embed>` | Yes |
| Inlined into the page's HTML | Yes. `<script>` added through `innerHTML` does not run, but event handlers such as `onload` do |

Using `<img>` everywhere is not enough by itself: an attacker can send a victim the file's direct URL.

## Why blocking `<script>` is not enough

This SVG contains no script tag and no literal `javascript:` text, but browsers decode the entity:

```xml
<svg xmlns="http://www.w3.org/2000/svg">
  <a href="&#x6a;avascript:alert(1)"><text y="20">Click</text></a>
</svg>
```

Other routes include `on*` attributes, `<foreignObject>`, animations that change `href`, CSS imports, and markup that HTML and XML parsers read differently.

## Reject unsafe SVGs

```ts
import { createGuard } from "blobguard";

const svgGuard = createGuard({
  maxBytes: 512 * 1024, // icons and logos are small
  allow: ["image/svg+xml"] as const,
});

export async function checkSvg(file: File) {
  const verdict = await svgGuard.inspectBlob(file);
  return verdict.ok ? null : verdict.code;
}
```

Both SVGs above return `SVG_ACTIVE_CONTENT`. The default policy also rejects external references (`SVG_EXTERNAL_REFERENCE`) and `<!DOCTYPE>` or `<!ENTITY>` declarations (`SVG_DTD_DISALLOWED`).

::: info Some legitimate files will be rejected
Design tools can export a `<!DOCTYPE>` or external links. Ask users to export a plain or optimized SVG instead of turning the checks off.
:::

## Reject or sanitize?

`blobguard` rejects unsafe files and never rewrites them. If you must accept arbitrary SVGs and remove the unsafe parts, use a sanitizer such as [DOMPurify](https://github.com/cure53/DOMPurify). If you only need a picture, converting the SVG to PNG removes scripting from the result.

## Serve SVGs safely

No scanner catches everything. Serve uploads from a separate domain with these headers:

```http
Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; sandbox
X-Content-Type-Options: nosniff
Content-Disposition: attachment
```

`Content-Disposition: attachment` makes direct visits download the file, while `<img>` tags keep working.

Try the encoded payload in the [playground](/playground), or see [everything the SVG inspector checks](/guide/formats#svg-image-svg-xml).
