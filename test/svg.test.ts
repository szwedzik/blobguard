import { describe, expect, it } from "vitest";
import { createGuard, type GuardPolicy, type GuardVerdict } from "../src/index.js";
import { concat, embedAt, makeSvg, utf8 } from "./fixtures.js";

type SvgPolicy = NonNullable<GuardPolicy["svg"]>;

function inspect(bytes: Uint8Array, svg: SvgPolicy = {}): GuardVerdict {
  return createGuard({
    maxBytes: 1024 * 1024,
    allow: ["image/svg+xml"],
    svg,
  }).inspect(bytes);
}

const codeOf = (v: GuardVerdict) => (v.ok ? "OK" : v.code);

describe("SVG — valid documents", () => {
  it("accepts a clean minimal SVG with local gradient url(#id) and xmlns URIs", () => {
    const svg = makeSvg(
      '<defs><linearGradient id="g"><stop offset="0%" stop-color="#f00"/></linearGradient></defs>' +
        '<style>rect { fill: url(#g); opacity: 0.9; }</style>' +
        '<!-- harmless <script> inside comment -->' +
        '<rect width="10" height="10" fill="url(#g)" xlink:href="#g"/>' +
        '<image href="data:image/png;base64,iVBORw0KGgo=" width="1" height="1"/>' +
        "<text>Żółw &amp; przyjaciele</text>",
      {
        prolog: '\uFEFF<?xml version="1.0" encoding="UTF-8"?>\n',
        attrs:
          'xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 10 10"',
      },
    );
    expect(inspect(svg)).toEqual({
      ok: true,
      detectedMime: "image/svg+xml",
      extension: "svg",
      size: svg.length,
      meta: {},
      warnings: [],
    });
  });

  it("works on a subarray with non-zero byteOffset", () => {
    const sub = embedAt(makeSvg(), 29);
    expect(inspect(sub)).toMatchObject({ ok: true, detectedMime: "image/svg+xml" });
  });
});

describe("SVG — XSS / active content", () => {
  it.each([
    ["<script>", "<script>alert(1)</script>"],
    ["uppercase <SCRIPT>", "<SCRIPT>alert(1)</SCRIPT>"],
    ["namespaced <svg:script>", "<svg:script>alert(1)</svg:script>"],
    ["<foreignObject>", '<foreignObject><div xmlns="http://www.w3.org/1999/xhtml">hi</div></foreignObject>'],
    ["<iframe>", '<iframe src="about:blank"/>'],
    ["<embed>", '<embed src="a.swf"/>'],
    ["<object>", '<object data="a"/>'],
    ["<applet>", '<applet code="A.class"/>'],
    ["<base>", '<base href="/"/>'],
    ["<meta>", '<meta http-equiv="refresh" content="0"/>'],
    ["<link>", '<link rel="stylesheet" href="a.css"/>'],
    ["<handler>", "<handler>alert(1)</handler>"],
    ["<listener>", '<listener event="load" handler="#h"/>'],
  ])("blocks element %s with SVG_ACTIVE_CONTENT", (_label, inner) => {
    expect(inspect(makeSvg(inner))).toMatchObject({
      ok: false,
      code: "SVG_ACTIVE_CONTENT",
      detectedMime: "image/svg+xml",
    });
  });

  it.each([
    ["onload on root", makeSvg(undefined, { attrs: 'xmlns="http://www.w3.org/2000/svg" onload="alert(1)"' })],
    ["onerror single-quoted", makeSvg("<image href='x' onerror='alert(1)'/>")],
    ["onclick unquoted", makeSvg("<rect width=10 height=10 onclick=alert(1)/>")],
    ["boolean onload without value", makeSvg("<rect onload/>")],
    ["namespaced ev:onload", makeSvg('<rect ev:onload="alert(1)"/>')],
    ["SMIL <set attributeName='onload'>", makeSvg('<set attributeName="onload" to="alert(1)"/>')],
    ["SMIL <animate to='javascript:...'>", makeSvg('<animate attributeName="href" to="javascript:alert(1)"/>')],
    ["SMIL <animate values='...;javascript:...'>", makeSvg('<animate attributeName="href" values="#ok; &#x6a;avascript:alert(1)"/>')],
  ])("blocks event handler / SMIL %s with SVG_ACTIVE_CONTENT", (_label, bytes) => {
    expect(codeOf(inspect(bytes))).toBe("SVG_ACTIVE_CONTENT");
  });

  it.each([
    ["javascript: in href", '<a href="javascript:alert(1)"><rect/></a>'],
    ["javascript: in xlink:href", '<a xlink:href="javascript:alert(1)"><rect/></a>'],
    ["vbscript: in href", '<a href="VBScript:msgbox(1)"><rect/></a>'],
    ["data:text/html in href", '<a href="data:text/html,<script>alert(1)</script>"><rect/></a>'],
    ["data:text/html;base64 in xlink:href", '<a xlink:href="data:text/html;base64,PHNjcmlwdD4="><rect/></a>'],
    ["hex entity &#x6a;avascript:", '<a href="&#x6a;avascript:alert(1)"><rect/></a>'],
    ["long leading-zero hex entity &#x000000006a;avascript:", '<a href="&#x000000006a;avascript:alert(1)"><rect/></a>'],
    ["decimal entity &#106;avascript:", '<a href="&#106;avascript:alert(1)"><rect/></a>'],
    ["semicolon-less decimal &#106avascript:", '<a href="&#106avascript:alert(1)"><rect/></a>'],
    ["semicolon-less hex java&#x09script:", '<a href="java&#x09script:alert(1)"><rect/></a>'],
    ["tab + named &colon; entity", '<a href="  java&#x09;script&colon;alert(1)"><rect/></a>'],
    ["null entity java&#0;script:", '<a href="java&#0;script:alert(1)"><rect/></a>'],
    ["unquoted href=javascript:...", "<a href=javascript:alert(1)><rect/></a>"],
    ["formaction javascript:", '<rect formaction="javascript:alert(1)"/>'],
    ["style attribute url(javascript:...)", '<rect style="fill: url(javascript:alert(1))"/>'],
    ["style CSS hex escape + entity", '<rect style="background: u\\72l(&#x6a;avascript:alert(1))"/>'],
    ["<style> comment-split url()", "<style>rect { background: url(/*c*/javascript:alert(1)); }</style>"],
    ["<style> CDATA active url()", "<style><![CDATA[rect { fill: url('data:text/html,<h1>x</h1>'); }]]></style>"],
  ])("blocks URI/CSS vector %s with SVG_ACTIVE_CONTENT", (_label, inner) => {
    expect(codeOf(inspect(makeSvg(inner)))).toBe("SVG_ACTIVE_CONTENT");
  });

  it("allows active content only when rejectActiveContent is false", () => {
    expect(codeOf(inspect(makeSvg("<script>1</script>"), { rejectActiveContent: false }))).toBe("OK");
  });
});

describe("SVG — XXE / DTD declarations", () => {
  it("blocks <!DOCTYPE> with SVG_DTD_DISALLOWED", () => {
    const svg = makeSvg(undefined, {
      prolog: '<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">',
    });
    expect(codeOf(inspect(svg))).toBe("SVG_DTD_DISALLOWED");
  });

  it("blocks XXE <!DOCTYPE [ <!ENTITY ...> ]> with SVG_DTD_DISALLOWED", () => {
    const svg = makeSvg("<text>&xxe;</text>", {
      prolog: '<!DOCTYPE svg [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>',
    });
    expect(codeOf(inspect(svg))).toBe("SVG_DTD_DISALLOWED");
  });

  it("blocks standalone <!ENTITY> inside body with SVG_DTD_DISALLOWED", () => {
    expect(codeOf(inspect(makeSvg('<!ENTITY x "y">')))).toBe("SVG_DTD_DISALLOWED");
  });

  it("allows <!DOCTYPE> when rejectDtd is false", () => {
    const svg = makeSvg(undefined, { prolog: "<!DOCTYPE svg>" });
    expect(codeOf(inspect(svg, { rejectDtd: false }))).toBe("OK");
  });
});

describe("SVG — external references / SSRF", () => {
  it.each([
    ["https:// in xlink:href", makeSvg('<image xlink:href="https://evil.example/a.png"/>')],
    ["http:// in href", makeSvg('<use href="http://evil.example/icons.svg#x"/>')],
    ["protocol-relative // in src", makeSvg('<rect src="//evil.example/x"/>')],
    ["entity-encoded https&#58;//", makeSvg('<image href="https&#58;//evil.example/a.png"/>')],
    ["style url(https://...)", makeSvg('<rect style="background: url(https://evil.example/bg.png)"/>')],
    ["presentation fill=url(https://...)", makeSvg('<rect fill="url(https://evil.example/p.svg#g)"/>')],
    ["<style> @import 'https://...'", makeSvg('<style>@import "https://evil.example/a.css";</style>')],
    ["<style> @import url(//...)", makeSvg("<style>@import url(//evil.example/a.css);</style>")],
    [
      "<?xml-stylesheet href='https://...'?>",
      makeSvg(undefined, { prolog: '<?xml-stylesheet type="text/css" href="https://evil.example/a.css"?>' }),
    ],
  ])("blocks %s with SVG_EXTERNAL_REFERENCE", (_label, bytes) => {
    expect(codeOf(inspect(bytes))).toBe("SVG_EXTERNAL_REFERENCE");
    expect(codeOf(inspect(bytes, { rejectExternalReferences: false }))).toBe("OK");
  });
});

describe("SVG — malformed UTF-8 & broken markup", () => {
  it.each([
    ["invalid UTF-8 bytes", concat(utf8("<svg>"), [0xff, 0xfe], utf8("</svg>"))],
    ["truncated UTF-8 multi-byte sequence", concat(utf8("<svg>"), [0xe2, 0x82], utf8("</svg>"))],
    ["null byte inside SVG", utf8("<svg>\0<rect/></svg>")],
    ["unterminated attribute quote", utf8('<svg width="10><rect/></svg>')],
    ["unterminated tag", utf8("<svg><rect width='10'")],
    ["unterminated comment inside body", utf8("<svg><!-- never ends</svg>")],
    ["unterminated CDATA", utf8("<svg><![CDATA[abc</svg>")],
    ["unclosed <style> tag", utf8("<svg><style>rect { fill: red; }</svg>")],
    ["malformed closing tag", utf8("<svg></123></svg>")],
  ])("rejects %s with MALFORMED_FILE", (_label, bytes) => {
    expect(codeOf(inspect(bytes))).toBe("MALFORMED_FILE");
  });
});
