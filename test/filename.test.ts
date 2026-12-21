import { describe, expect, it } from "vitest";
import { checkFilename, getExtension } from "../src/filename.js";

const DEFAULT_OPTS = { blockDoubleExtensions: true, maxLength: 255 } as const;
const check = (
  name: unknown,
  opts: { blockDoubleExtensions: boolean; maxLength: number } = DEFAULT_OPTS,
) => checkFilename(name, opts);

describe("checkFilename — accepted names", () => {
  it.each([
    ["photo.png", "photo.png", "png"],
    ["  Photo.PNG  ", "Photo.PNG", "png"],
    ["my photo (1).jpeg", "my photo (1).jpeg", "jpeg"],
    ["report.final.v2.pdf", "report.final.v2.pdf", "pdf"],
    ["archive.tar.zip", "archive.tar.zip", "zip"],
    ["zdjęcie-żółw.webp", "zdjęcie-żółw.webp", "webp"],
    ["README", "README", undefined],
    ["CONTRACT.png", "CONTRACT.png", "png"],
    ["com10.png", "com10.png", "png"],
    ["nullable.jpg", "nullable.jpg", "jpg"],
    ["semi;colon.png", "semi;colon.png", "png"],
  ])("%j → %j", (input, safe, ext) => {
    const r = check(input);
    expect(r).toEqual({ ok: true, safeFilename: safe, extension: ext });
  });
});

describe("checkFilename — rejected names", () => {
  it.each([
    ["null byte", "evil.php\0.png"],
    ["newline", "a\nb.png"],
    ["tab", "\tphoto.png"],
    ["unit separator", "a\x1fb.png"],
    ["DEL", "a\x7fb.png"],
    ["C1 control (NEL)", "a\u0085b.png"],
    ["RTL override", "invoice\u202Egpj.exe"],
    ["LRE", "a\u202Ab.png"],
    ["isolate LRI", "a\u2066b.png"],
    ["isolate PDI", "a\u2069b.png"],
    ["RLM", "a\u200Fb.png"],
    ["lone surrogate", "a\uD800b.png"],
    ["forward slash", "dir/photo.png"],
    ["backslash", "dir\\photo.png"],
    ["traversal", "../photo.png"],
    ["windows traversal", "..\\..\\photo.png"],
    ["bare dotdot", ".."],
    ["embedded dotdot", "my..photo.png"],
    ["empty", ""],
    ["whitespace only", "   "],
    ["trailing dot", "shell.php."],
    ["single dot", "."],
    [".php.jpg", "shell.php.jpg"],
    [".exe.png", "invoice.exe.png"],
    [".html.pdf", "page.html.pdf"],
    [".js.svg", "drawing.js.svg"],
    ["mixed case .PhP.JPG", "SHELL.PhP.JPG"],
    ["dotfile double ext", ".php.png"],
    ["triple ext", "a.b.phtml.gif"],
    ["padded inner ext", "a.php .png"],
    ["NTFS alternate data stream", "evil.php:innocent.png"],
    ["drive-relative path", "C:avatar.png"],
    ["IIS semicolon inner ext", "shell.php;.jpg"],
    ["semicolon inner ext with suffix", "shell.asp;x.png"],
    ["reserved device CON.png", "CON.png"],
    ["reserved device NUL", "NUL"],
    ["reserved device lowercase lpt9.txt", "lpt9.txt"],
    ["reserved device COM1 with double ext", "com1.tar.gz"],
    ["reserved device with space before ext", "aux .png"],
  ])("rejects %s", (_label, input) => {
    const r = check(input);
    expect(r.ok).toBe(false);
  });

  it("reports a clear reason for null bytes and BiDi controls", () => {
    expect(check("a\0.png")).toMatchObject({ ok: false, reason: "Filename contains a null byte" });
    expect(check("a\u202E.png")).toMatchObject({ ok: false, details: { codePoint: "U+202E" } });
  });

  it("rejects non-string input", () => {
    expect(check(42).ok).toBe(false);
    expect(check(undefined).ok).toBe(false);
  });

  it("enforces maxLength (default 255)", () => {
    const ok = "a".repeat(251) + ".png";
    const tooLong = "a".repeat(252) + ".png";
    expect(check(ok).ok).toBe(true);
    expect(check(tooLong)).toMatchObject({ ok: false, details: { length: 256, maxLength: 255 } });
    expect(check("abcdef.png", { blockDoubleExtensions: true, maxLength: 5 }).ok).toBe(false);
  });

  it("allows dangerous double extensions when blockDoubleExtensions is false", () => {
    expect(check("shell.php.jpg", { blockDoubleExtensions: false, maxLength: 255 })).toEqual({
      ok: true,
      safeFilename: "shell.php.jpg",
      extension: "jpg",
    });
  });
});

describe("getExtension", () => {
  it.each([
    ["a.PNG", "png"],
    ["a.tar.gz", "gz"],
    ["noext", undefined],
    ["trailing.", undefined],
    [".htaccess", "htaccess"],
  ])("%j → %j", (input, expected) => {
    expect(getExtension(input)).toBe(expected);
  });
});
