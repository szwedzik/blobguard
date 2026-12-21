import { describe, expect, it } from "vitest";
import { createGuard, type GuardPolicy, type GuardVerdict } from "../src/index.js";
import { decodeEntities } from "../src/inspectors/svg.js";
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
        "<style>rect { fill: url(#g); opacity: 0.9; }</style>" +
        "<!-- harmless <script> inside comment -->" +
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
    [
      "<foreignObject>",
      '<foreignObject><div xmlns="http://www.w3.org/1999/xhtml">hi</div></foreignObject>',
    ],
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
    [
      "onload on root",
      makeSvg(undefined, { attrs: 'xmlns="http://www.w3.org/2000/svg" onload="alert(1)"' }),
    ],
    ["onerror single-quoted", makeSvg("<image href='x' onerror='alert(1)'/>")],
    ["onclick unquoted", makeSvg("<rect width=10 height=10 onclick=alert(1)/>")],
    ["boolean onload without value", makeSvg("<rect onload/>")],
    ["namespaced ev:onload", makeSvg('<rect ev:onload="alert(1)"/>')],
    ["SMIL <set attributeName='onload'>", makeSvg('<set attributeName="onload" to="alert(1)"/>')],
    [
      "SMIL <animate to='javascript:...'>",
      makeSvg('<animate attributeName="href" to="javascript:alert(1)"/>'),
    ],
    [
      "SMIL <animate values='...;javascript:...'>",
      makeSvg('<animate attributeName="href" values="#ok; &#x6a;avascript:alert(1)"/>'),
    ],
  ])("blocks event handler / SMIL %s with SVG_ACTIVE_CONTENT", (_label, bytes) => {
    expect(codeOf(inspect(bytes))).toBe("SVG_ACTIVE_CONTENT");
  });

  it.each([
    ["javascript: in href", '<a href="javascript:alert(1)"><rect/></a>'],
    ["javascript: in xlink:href", '<a xlink:href="javascript:alert(1)"><rect/></a>'],
    ["vbscript: in href", '<a href="VBScript:msgbox(1)"><rect/></a>'],
    ["data:text/html in href", '<a href="data:text/html,<script>alert(1)</script>"><rect/></a>'],
    [
      "data:text/html;base64 in xlink:href",
      '<a xlink:href="data:text/html;base64,PHNjcmlwdD4="><rect/></a>',
    ],
    ["hex entity &#x6a;avascript:", '<a href="&#x6a;avascript:alert(1)"><rect/></a>'],
    [
      "long leading-zero hex entity &#x000000006a;avascript:",
      '<a href="&#x000000006a;avascript:alert(1)"><rect/></a>',
    ],
    ["decimal entity &#106;avascript:", '<a href="&#106;avascript:alert(1)"><rect/></a>'],
    ["semicolon-less decimal &#106avascript:", '<a href="&#106avascript:alert(1)"><rect/></a>'],
    ["semicolon-less hex java&#x09script:", '<a href="java&#x09script:alert(1)"><rect/></a>'],
    ["tab + named &colon; entity", '<a href="  java&#x09;script&colon;alert(1)"><rect/></a>'],
    ["null entity java&#0;script:", '<a href="java&#0;script:alert(1)"><rect/></a>'],
    ["unquoted href=javascript:...", "<a href=javascript:alert(1)><rect/></a>"],
    ["formaction javascript:", '<rect formaction="javascript:alert(1)"/>'],
    ["style attribute url(javascript:...)", '<rect style="fill: url(javascript:alert(1))"/>'],
    [
      "style CSS hex escape + entity",
      '<rect style="background: u\\72l(&#x6a;avascript:alert(1))"/>',
    ],
    [
      "<style> comment-split url()",
      "<style>rect { background: url(/*c*/javascript:alert(1)); }</style>",
    ],
    [
      "<style> CDATA active url()",
      "<style><![CDATA[rect { fill: url('data:text/html,<h1>x</h1>'); }]]></style>",
    ],
  ])("blocks URI/CSS vector %s with SVG_ACTIVE_CONTENT", (_label, inner) => {
    expect(codeOf(inspect(makeSvg(inner)))).toBe("SVG_ACTIVE_CONTENT");
  });

  it.each([
    ["data:image/svg+xml in href", '<image href="data:image/svg+xml;base64,PHN2Zz4="/>'],
    ["data:application/xhtml+xml in href", '<a href="data:application/xhtml+xml,<x/>"><rect/></a>'],
    ["data:text/xml in xlink:href", '<a xlink:href="data:text/xml,<x/>"><rect/></a>'],
    ["bare data:, in href", '<a href="data:,hello"><rect/></a>'],
    ["data:image/pngx (not an allowlisted type)", '<image href="data:image/pngx,AAAA"/>'],
    ["CSS url(data:text/css,...)", "<style>rect { background: url(data:text/css,a{}) }</style>"],
    ["CSS url(data:image/svg+xml,...)", "<rect style=\"fill: url('data:image/svg+xml,<svg/>')\"/>"],
    ["<xsl:stylesheet> element", '<xsl:stylesheet version="1.0"/>'],
    ["<xsl:transform> element", '<xsl:transform version="1.0"/>'],
    [
      "simplified stylesheet via XSLT namespace declaration",
      '<g xmlns:x="http://www.w3.org/1999/XSL/Transform" x:version="1.0"/>',
    ],
    [
      "SMIL values split by &semi;",
      '<animate attributeName="href" values="#ok&semi;javascript:alert(1)"/>',
    ],
  ])("blocks %s with SVG_ACTIVE_CONTENT", (_label, inner) => {
    expect(codeOf(inspect(makeSvg(inner)))).toBe("SVG_ACTIVE_CONTENT");
  });

  it.each([
    [
      'type="text/xsl" with data: href',
      '<?xml-stylesheet type="text/xsl" href="data:text/xsl;base64,PHg+"?>',
    ],
    ['type="text/xsl" with local href', '<?xml-stylesheet type="text/xsl" href="#transform"?>'],
    ['type="application/xslt+xml"', '<?xml-stylesheet type="application/xslt+xml" href="t.xsl"?>'],
    [
      'type="TEXT/XML; charset=utf-8"',
      '<?xml-stylesheet type="TEXT/XML; charset=utf-8" href="t.xml"?>',
    ],
    // WebKit/Blink also run XSLT for these types.
    ['type="application/xhtml+xml"', '<?xml-stylesheet type="application/xhtml+xml" href="#a"?>'],
    ['type="application/rss+xml"', '<?xml-stylesheet type="application/rss+xml" href="t.xml"?>'],
    ['type="application/atom+xml"', '<?xml-stylesheet type="application/atom+xml" href="t.xml"?>'],
    ['empty type=""', '<?xml-stylesheet type="" href="t.xsl"?>'],
    [
      'type="text/css" with data:image/png href',
      '<?xml-stylesheet type="text/css" href="data:image/png;base64,AAAA"?>',
    ],
  ])("blocks <?xml-stylesheet?> %s with SVG_ACTIVE_CONTENT", (_label, prolog) => {
    expect(codeOf(inspect(makeSvg(undefined, { prolog })))).toBe("SVG_ACTIVE_CONTENT");
  });

  it.each([
    '<?xml-stylesheet type="text/css" href="theme.css"?>',
    '<?xml-stylesheet href="theme.css"?>',
    '<?xml-stylesheet type="text/css; charset=utf-8" href="theme.css" media="screen"?>',
  ])("keeps a plain CSS stylesheet instruction: %s", (prolog) => {
    expect(codeOf(inspect(makeSvg(undefined, { prolog })))).toBe("OK");
  });

  it.each([
    '<?xml-stylesheet type="text/xsl" type="text/css" href="b.svg"?>',
    '<?xml-stylesheet type="text/xsl" TYPE="text/css" href="b.svg"?>',
  ])("rejects duplicate <?xml-stylesheet?> pseudo-attributes: %s", (prolog) => {
    // Gecko uses the first `type`, so a later duplicate must not hide an XSLT type.
    expect(codeOf(inspect(makeSvg(undefined, { prolog })))).toBe("MALFORMED_FILE");
  });

  it("accepts inert raster data: URIs, local fragments and relative paths", () => {
    const svg = makeSvg(
      '<image href="data:image/jpeg;base64,/9j/" srcset="a.png 1x, data:image/webp;base64,UklG 2x"/>' +
        '<use href="icons.svg#star"/><a href="#top"><rect/></a>' +
        '<style>rect { background: image-set("a.png" 1x, url(b.png) 2x); content: "a\\"b"; }</style>',
    );
    expect(codeOf(inspect(svg))).toBe("OK");
  });

  it("allows active content only when rejectActiveContent is false", () => {
    expect(codeOf(inspect(makeSvg("<script>1</script>"), { rejectActiveContent: false }))).toBe(
      "OK",
    );
  });
});

describe("SVG — XXE / DTD declarations", () => {
  it("blocks <!DOCTYPE> with SVG_DTD_DISALLOWED", () => {
    const svg = makeSvg(undefined, {
      prolog:
        '<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">',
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
    [
      "style url(https://...)",
      makeSvg('<rect style="background: url(https://evil.example/bg.png)"/>'),
    ],
    [
      "presentation fill=url(https://...)",
      makeSvg('<rect fill="url(https://evil.example/p.svg#g)"/>'),
    ],
    [
      "<style> @import 'https://...'",
      makeSvg('<style>@import "https://evil.example/a.css";</style>'),
    ],
    ["<style> @import url(//...)", makeSvg("<style>@import url(//evil.example/a.css);</style>")],
    [
      "<?xml-stylesheet href='https://...'?>",
      makeSvg(undefined, {
        prolog: '<?xml-stylesheet type="text/css" href="https://evil.example/a.css"?>',
      }),
    ],
    ["file:///etc/passwd in href", makeSvg('<image href="file:///etc/passwd"/>')],
    ["ftp:// in xlink:href", makeSvg('<use xlink:href="ftp://evil.example/a.svg#x"/>')],
    ["wss:// in src", makeSvg('<rect src="wss://evil.example/socket"/>')],
    ["backslash scheme-relative \\\\host", makeSvg('<image href="\\\\evil.example\\a.png"/>')],
    [
      "entity-encoded scheme-relative &sol;&sol;",
      makeSvg('<image href="&sol;&sol;evil.example/a.png"/>'),
    ],
    [
      "srcset candidate split by &comma;",
      makeSvg('<image srcset="a.png 1x&comma; https://evil.example/b.png 2x"/>'),
    ],
    ["ping second URL", makeSvg('<a ping="/local https://evil.example/track"><rect/></a>')],
    ["poster", makeSvg('<rect poster="https://evil.example/p.png"/>')],
    [
      "SMIL <set to='https://...'>",
      makeSvg('<set attributeName="href" to="https://evil.example/x.svg"/>'),
    ],
    ["SMIL values list", makeSvg('<animate attributeName="href" values="#a;//evil.example/b"/>')],
    [
      "CSS image-set()",
      makeSvg('<style>rect { background: image-set("https://evil.example/a.png" 1x); }</style>'),
    ],
    [
      "CSS -webkit-image-set()",
      makeSvg("<rect style=\"background: -webkit-image-set('//evil.example/a.png' 1x)\"/>"),
    ],
    [
      "CSS string containing /* hides url()",
      makeSvg(
        '<style>a { content: "/*" } rect { background: url(https://evil.example/x.png) } b { content: "*/" }</style>',
      ),
    ],
    [
      "CSS hex escape + CRLF \\75\\r\\nrl()",
      makeSvg("<style>rect { background: \\75\r\nrl(https://evil.example/x.png) }</style>"),
    ],
    [
      "CSS escaped newline inside a string",
      makeSvg('<style>@import "https:\\\n//evil.example/a.css";</style>'),
    ],
    [
      "<style> url split by XML comment",
      makeSvg("<style>rect { background: ur<!--x-->l(https://evil.example/x.png) }</style>"),
    ],
    [
      "CSS bad-url token with a quote desyncs strings",
      makeSvg(
        '<style>a{b:url(x"y)} c{d:"/*"} e{background:url(//evil.example/p)} f{g:"*/"}</style>',
      ),
    ],
    [
      "CSS /* inside an unquoted url() is not a comment",
      makeSvg(
        "<style>a{background:url(a/*)} b{background:url(//evil.example/p)} c{x:'*/'}</style>",
      ),
    ],
    [
      "entity in CDATA stays literal inside a CSS string",
      makeSvg(
        '<style><![CDATA[x{y:"&quot;/*"} z{background:url(//evil.example/p)} w{v:"*/"}]]></style>',
      ),
    ],
    [
      "<style> url split by CDATA",
      makeSvg("<style>rect { background: ur<![CDATA[l(https://evil.example/x.png)]]> }</style>"),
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
    ["HTML --!> comment differential", makeSvg("<!-- x --!><script>alert(1)</script> -->")],
    ["'--' inside a comment", makeSvg("<!-- a -- b -->")],
    ["comment ending in '--->'", makeSvg("<!-- a --->")],
    ["HTML-closed empty comment <!-->", makeSvg("<!--><img src=x onerror=alert(1)>-->")],
    ["HTML-closed empty comment <!--->", makeSvg("<!---><img src=x onerror=alert(1)>-->")],
    ["'>' inside a processing instruction", makeSvg("<?x ><img src=x onerror=alert(1)>?>")],
    ["unknown <! declaration", makeSvg('<!x "><img src=x onerror=alert(1)>">')],
    ["lowercase <![cdata[", makeSvg("<![cdata[><img src=x onerror=alert(1)>]]>")],
  ])("rejects %s with MALFORMED_FILE", (_label, bytes) => {
    expect(codeOf(inspect(bytes))).toBe("MALFORMED_FILE");
  });
  it("rejects CDATA before the <svg> root", () => {
    // HTML treats it as a bogus comment ending at the first ">"; the sniffer or inspector rejects it.
    const bytes = utf8(
      '<?xml version="1.0"?><![CDATA[x]]><svg xmlns="http://www.w3.org/2000/svg"/>',
    );
    expect(inspect(bytes).ok).toBe(false);
  });
});

describe("SVG — entity decoding", () => {
  it("decodes the added named entities", () => {
    expect(decodeEntities("&comma;&semi;&commat;&period;&excl;&quest;&num;&equals;&plus;")).toBe(
      ",;@.!?#=+",
    );
  });

  it("never resolves Object.prototype members as named entities", () => {
    const input = "&constructor;&toString;&hasOwnProperty;&valueOf;";
    expect(decodeEntities(input)).toBe(input);
    expect(codeOf(inspect(makeSvg('<rect fill="&constructor;" style="x:&toString;"/>')))).toBe(
      "OK",
    );
  });

  it("handles entity-dense 2 MB attributes quickly without single-character churn", () => {
    const dense = "&#".repeat(1_000_000);
    const svg = makeSvg(`<rect data-x="${dense}"/>`);
    const started = performance.now();
    const verdict = createGuard({ maxBytes: 4 * 1024 * 1024, allow: ["image/svg+xml"] }).inspect(
      svg,
    );
    const elapsedMs = performance.now() - started;
    expect(verdict.ok).toBe(true);
    expect(elapsedMs).toBeLessThan(500);
  });
});
