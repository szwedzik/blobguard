import { describe, expect, it } from "vitest";
import { createGuard, type GuardPolicy, type GuardVerdict } from "../src/index.js";
import { concat, embedAt, latin1, makePdf } from "./fixtures.js";

type PdfPolicy = NonNullable<GuardPolicy["pdf"]>;

function inspect(bytes: Uint8Array, pdf: PdfPolicy = {}): GuardVerdict {
  return createGuard({
    maxBytes: 2 * 1024 * 1024,
    allow: ["application/pdf"],
    pdf,
  }).inspect(bytes);
}

const codeOf = (v: GuardVerdict) => (v.ok ? "OK" : v.code);

describe("PDF — valid documents", () => {
  it("accepts a clean minimal PDF", () => {
    const pdf = makePdf();
    expect(inspect(pdf)).toEqual({
      ok: true,
      detectedMime: "application/pdf",
      extension: "pdf",
      size: pdf.length,
      meta: {},
      warnings: [],
    });
  });

  it("accepts %PDF- preceded by junk within the first 1024 bytes", () => {
    expect(codeOf(inspect(makePdf({ prefix: "0".repeat(512) })))).toBe("OK");
  });

  it("does not false-positive on benign prefix/case-distinct names or binary stream bytes", () => {
    const pdf = makePdf({
      extraObjects: [
        "<< /Type /Font /BaseFont /JSXSans /AAR 1 /JavaScripted false /javascript (literal) >>",
        "<< /Length 12 >>\nstream\n\x00\xff/#zz\x80\xfe/NotActive\x01\x02\nendstream",
      ],
    });
    expect(codeOf(inspect(pdf))).toBe("OK");
  });

  it("works on a subarray with non-zero byteOffset", () => {
    const sub = embedAt(makePdf(), 31);
    expect(inspect(sub)).toMatchObject({ ok: true, detectedMime: "application/pdf" });
  });
});

describe("PDF — active content detection", () => {
  it.each([
    "/JavaScript",
    "/JS",
    "/OpenAction",
    "/AA",
    "/Launch",
    "/EmbeddedFile",
    "/RichMedia",
    "/XFA",
    "/SubmitForm",
    "/GoToR",
    "/EF",
    "/EmbeddedFiles",
    "/GoToE",
    "/ImportData",
    "/Encrypt",
    "/Rendition",
    "/Sound",
    "/Movie",
    "/Named",
  ])("blocks dangerous PDF name token %s with PDF_ACTIVE_CONTENT", (token) => {
    const pdf = makePdf({ catalogExtra: `${token} << >>` });
    expect(inspect(pdf)).toMatchObject({
      ok: false,
      code: "PDF_ACTIVE_CONTENT",
      detectedMime: "application/pdf",
      details: { token },
    });
  });

  it.each([
    ["hex-obfuscated /J#61vaScript", "/J#61vaScript", "/JavaScript"],
    ["fully hex-encoded /#4A#53", "/#4A#53", "/JS"],
    ["mixed-case hex /Open#41ction", "/Open#41ction", "/OpenAction"],
    ["hex /#4c#61#75#6e#63#68", "/#4c#61#75#6e#63#68", "/Launch"],
    [
      "adjacent tokens without whitespace /Foo/OpenAction<<>>",
      "/Foo/OpenAction<<>>",
      "/OpenAction",
    ],
    ["parenthesis delimiter /JS(app.alert(1))", "/JS(app.alert(1))", "/JS"],
    ["array delimiter /XFA[(config) 4 0 R]", "/XFA[(config) 4 0 R]", "/XFA"],
  ])("blocks %s with PDF_ACTIVE_CONTENT", (_label, catalogExtra, expectedToken) => {
    const pdf = makePdf({ catalogExtra });
    expect(inspect(pdf)).toMatchObject({
      ok: false,
      code: "PDF_ACTIVE_CONTENT",
      details: { token: expectedToken },
    });
  });

  it("allows active tokens when pdf.rejectActiveContent is false", () => {
    const pdf = makePdf({ catalogExtra: "/OpenAction << /S /JavaScript /JS (app.alert(1)) >>" });
    expect(codeOf(inspect(pdf, { rejectActiveContent: false }))).toBe("OK");
  });
});

describe("PDF — malformed inputs", () => {
  it.each([
    ["missing %%EOF", makePdf({ omitEof: true })],
    ["%%EOF buried >2 KiB before trailing garbage", makePdf({ trailing: "x".repeat(3000) })],
    ["invalid version header %PDF-X.Y", latin1("%PDF-abc\n1 0 obj <<>> endobj\n%%EOF\n")],
    ["truncated right after %PDF-", latin1("%PDF-1")],
    ["header without body or %%EOF", concat(latin1("%PDF-1.7\n"), new Uint8Array(32))],
  ])("rejects %s with MALFORMED_FILE", (_label, bytes) => {
    expect(codeOf(inspect(bytes))).toBe("MALFORMED_FILE");
  });
});
