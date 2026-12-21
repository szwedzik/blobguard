import { describe, expect, it, vi } from "vitest";
import {
  createGuard,
  type AllowedMime,
  type GuardPolicy,
  type GuardVerdict,
} from "../src/index.js";
import { normalizeMime } from "../src/guard.js";
import { looksLikeSvg, sniff } from "../src/sniff.js";
import {
  concat,
  embedAt,
  makeGif,
  makeJpeg,
  makePdf,
  makePng,
  makeSvg,
  makeWebpVp8,
  makeWebpVp8L,
  makeWebpVp8X,
  makeZip,
  utf8,
} from "./fixtures.js";

const ALL: AllowedMime[] = [
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/gif",
  "application/zip",
  "image/svg+xml",
  "application/pdf",
];

const guardWith = (overrides: Partial<GuardPolicy> = {}) =>
  createGuard({ maxBytes: 1024 * 1024, allow: ALL, ...overrides });

/** True if the verdict succeeded for the expected MIME. */
function reachedInspector(v: GuardVerdict, mime: AllowedMime): boolean {
  return v.ok && v.detectedMime === mime;
}

const codeOf = (v: GuardVerdict) => (v.ok ? "OK" : v.code);

// ---------------------------------------------------------------------------

describe("createGuard — eager policy validation", () => {
  it.each([
    ["maxBytes 0", { maxBytes: 0, allow: ALL }],
    ["maxBytes negative", { maxBytes: -1, allow: ALL }],
    ["maxBytes NaN", { maxBytes: Number.NaN, allow: ALL }],
    ["maxBytes Infinity", { maxBytes: Number.POSITIVE_INFINITY, allow: ALL }],
    ["minBytes negative", { maxBytes: 10, minBytes: -1, allow: ALL }],
    ["minBytes > maxBytes", { maxBytes: 10, minBytes: 11, allow: ALL }],
    ["allow empty", { maxBytes: 10, allow: [] }],
    ["allow unknown MIME", { maxBytes: 10, allow: ["text/html"] }],
    ["image.maxWidth 0", { maxBytes: 10, allow: ALL, image: { maxWidth: 0 } }],
    ["zip.maxEntries fractional", { maxBytes: 10, allow: ALL, zip: { maxEntries: 1.5 } }],
    ["filename.maxLength negative", { maxBytes: 10, allow: ALL, filename: { maxLength: -5 } }],
  ])("throws RangeError for %s", (_label, policy) => {
    expect(() => createGuard(policy as GuardPolicy)).toThrow(RangeError);
  });

  it("throws TypeError for non-object policy or wrongly-typed booleans", () => {
    expect(() => createGuard(null as unknown as GuardPolicy)).toThrow(TypeError);
    expect(() =>
      createGuard({ maxBytes: 10, allow: ALL, strictMimeMatch: "yes" } as unknown as GuardPolicy),
    ).toThrow(TypeError);
    expect(() =>
      createGuard({ maxBytes: 10, allow: ALL, svg: "strict" } as unknown as GuardPolicy),
    ).toThrow(TypeError);
  });

  it("accepts a minimal valid policy and returns a frozen guard", () => {
    const guard = createGuard({ maxBytes: 1, allow: ["image/png"] });
    expect(Object.isFrozen(guard)).toBe(true);
    expect(typeof guard.inspect).toBe("function");
    expect(typeof guard.inspectBlob).toBe("function");
  });

  it("guard methods work when destructured", () => {
    const { inspect } = guardWith();
    expect(codeOf(inspect(new Uint8Array(0)))).toBe("EMPTY_FILE");
  });
});

// ---------------------------------------------------------------------------

describe("sniff — magic bytes", () => {
  it.each<[string, Uint8Array, AllowedMime]>([
    ["PNG", makePng(), "image/png"],
    ["JPEG", makeJpeg(), "image/jpeg"],
    ["WebP VP8", makeWebpVp8(), "image/webp"],
    ["WebP VP8L", makeWebpVp8L(), "image/webp"],
    ["WebP VP8X", makeWebpVp8X(), "image/webp"],
    ["GIF89a", makeGif(), "image/gif"],
    ["GIF87a", makeGif({ version: "87a" }), "image/gif"],
    ["ZIP", makeZip([{ name: "a.txt" }]), "application/zip"],
    ["empty ZIP", makeZip([]), "application/zip"],
    ["SVG", makeSvg(), "image/svg+xml"],
    ["PDF", makePdf(), "application/pdf"],
  ])("detects %s", (_label, bytes, mime) => {
    expect(sniff(bytes)).toBe(mime);
  });

  it("detects %PDF- within the first 1024 bytes but not beyond", () => {
    expect(sniff(makePdf({ prefix: "x".repeat(1000) }))).toBe("application/pdf");
    expect(sniff(makePdf({ prefix: "x".repeat(1023) }))).toBe("application/pdf");
    expect(sniff(makePdf({ prefix: "x".repeat(1024) }))).toBeUndefined();
  });

  it("prefers SVG over an embedded %PDF- marker that is not at offset 0", () => {
    expect(sniff(makeSvg("<!-- %PDF-1.4 -->"))).toBe("image/svg+xml");
  });

  it.each([
    ["BOM + XML declaration", '\uFEFF<?xml version="1.0" encoding="UTF-8"?>\n'],
    ["leading whitespace", "\n\t  "],
    ["comments", "<!-- one --><!-- two -->\n"],
    ["stylesheet PI", '<?xml-stylesheet href="a.css"?>'],
    ["DOCTYPE with internal subset", '<!DOCTYPE svg [ <!ENTITY x "y>z"> ]>'],
    [
      "public DOCTYPE",
      '<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">',
    ],
  ])("detects SVG with prolog: %s", (_label, prolog) => {
    expect(sniff(makeSvg(undefined, { prolog }))).toBe("image/svg+xml");
  });

  it.each([
    ["HTML", "<!doctype html><html><body><svg></svg></body></html>"],
    ["svg-prefixed element", "<svgfoo></svgfoo>"],
    ["truncated root", "<svg"],
    ["unterminated comment", "<!-- never closed <svg>"],
    ["unterminated PI", "<?xml version='1.0' <svg>"],
    ["plain text", "hello world"],
    ["text before root", "x<svg></svg>"],
  ])("does not detect SVG for %s", (_label, text) => {
    expect(looksLikeSvg(utf8(text))).toBe(false);
    expect(sniff(utf8(text))).toBeUndefined();
  });

  it("caps the number of prolog items", () => {
    const text = "<!---->".repeat(300) + "<svg></svg>";
    expect(looksLikeSvg(utf8(text))).toBe(false);
  });

  it("returns undefined for unknown / too-short input", () => {
    expect(sniff(new Uint8Array([0x89, 0x50]))).toBeUndefined();
    expect(sniff(utf8("RIFF....WAVE"))).toBeUndefined();
    expect(sniff(new Uint8Array(64))).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------

describe("pipeline — size gates", () => {
  it("rejects empty input with EMPTY_FILE (before filename checks)", () => {
    expect(codeOf(guardWith().inspect(new Uint8Array(0), { filename: "../x" }))).toBe("EMPTY_FILE");
  });

  it("rejects input below minBytes with FILE_TOO_SMALL", () => {
    const v = guardWith({ minBytes: 1000 }).inspect(makePng());
    expect(v).toMatchObject({ ok: false, code: "FILE_TOO_SMALL", details: { minBytes: 1000 } });
  });

  it("rejects input above maxBytes with FILE_TOO_LARGE", () => {
    const v = guardWith({ maxBytes: 10 }).inspect(makePng());
    expect(v).toMatchObject({ ok: false, code: "FILE_TOO_LARGE", details: { maxBytes: 10 } });
  });

  it("throws TypeError for non-Uint8Array input", () => {
    const guard = guardWith();
    expect(() => guard.inspect("hello" as unknown as Uint8Array)).toThrow(TypeError);
    expect(() => guard.inspect(new ArrayBuffer(8) as unknown as Uint8Array)).toThrow(TypeError);
  });
});

describe("pipeline — filename, type, MIME and extension checks", () => {
  it("rejects unsafe filenames before sniffing", () => {
    const v = guardWith().inspect(utf8("not a real file"), { filename: "../../etc/passwd" });
    expect(codeOf(v)).toBe("UNSAFE_FILENAME");
  });

  it("rejects dangerous double extensions", () => {
    expect(codeOf(guardWith().inspect(makePng(), { filename: "shell.php.png" }))).toBe(
      "UNSAFE_FILENAME",
    );
  });

  it("rejects unknown content with UNSUPPORTED_TYPE and suspected-type hints", () => {
    expect(guardWith().inspect(utf8("#!/bin/sh\nrm -rf /\n"))).toMatchObject({
      ok: false,
      code: "UNSUPPORTED_TYPE",
      details: { suspected: "script" },
    });
    expect(guardWith().inspect(utf8("<html><script>alert(1)</script></html>"))).toMatchObject({
      ok: false,
      code: "UNSUPPORTED_TYPE",
      details: { suspected: "html" },
    });
    expect(guardWith().inspect(utf8("  \n<!DOCTYPE html><body>x</body>"))).toMatchObject({
      ok: false,
      code: "UNSUPPORTED_TYPE",
      details: { suspected: "html" },
    });
    expect(guardWith().inspect(utf8("<?php system($_GET['c']); ?>"))).toMatchObject({
      ok: false,
      code: "UNSUPPORTED_TYPE",
      details: { suspected: "php" },
    });
    expect(
      guardWith().inspect(new Uint8Array([0xef, 0xbb, 0xbf, ...utf8("<?= 1 ?>")])),
    ).toMatchObject({
      ok: false,
      code: "UNSUPPORTED_TYPE",
      details: { suspected: "php" },
    });
    expect(guardWith().inspect(new Uint8Array([0x4d, 0x5a, 0x90, 0x00]))).toMatchObject({
      ok: false,
      code: "UNSUPPORTED_TYPE",
      details: { suspected: "pe-executable" },
    });
    expect(guardWith().inspect(new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x02]))).toMatchObject({
      ok: false,
      code: "UNSUPPORTED_TYPE",
      details: { suspected: "elf-executable" },
    });
    const plain = guardWith().inspect(utf8("hello world"));
    expect(plain).toMatchObject({ ok: false, code: "UNSUPPORTED_TYPE" });
    expect("details" in plain ? plain.details : undefined).toBeUndefined();
  });

  it("rejects types outside the allowlist with DISALLOWED_MIME (+ detectedMime)", () => {
    const v = guardWith({ allow: ["image/png"] }).inspect(makeGif());
    expect(v).toMatchObject({ ok: false, code: "DISALLOWED_MIME", detectedMime: "image/gif" });
  });

  it("rejects declared MIME mismatches", () => {
    const v = guardWith().inspect(makePng(), { declaredMime: "image/gif" });
    expect(v).toMatchObject({
      ok: false,
      code: "MIME_MISMATCH",
      detectedMime: "image/png",
      details: { declaredMime: "image/gif" },
    });
    expect(codeOf(guardWith().inspect(makeSvg(), { declaredMime: "text/html" }))).toBe(
      "MIME_MISMATCH",
    );
    expect(codeOf(guardWith().inspect(makePng(), { declaredMime: 5 as unknown as string }))).toBe(
      "MIME_MISMATCH",
    );
  });

  it("normalizes declared MIME (case, params, aliases)", () => {
    expect(normalizeMime("IMAGE/PNG; charset=binary")).toBe("image/png");
    expect(normalizeMime(" image/jpg ")).toBe("image/jpeg");
    expect(normalizeMime("application/x-zip-compressed")).toBe("application/zip");

    const guard = guardWith();
    expect(
      reachedInspector(guard.inspect(makePng(), { declaredMime: "IMAGE/PNG; q=1" }), "image/png"),
    ).toBe(true);
    expect(
      reachedInspector(guard.inspect(makeJpeg(), { declaredMime: "image/jpg" }), "image/jpeg"),
    ).toBe(true);
    expect(reachedInspector(guard.inspect(makePng(), { declaredMime: "" }), "image/png")).toBe(
      true,
    );
  });

  it.each(["__proto__", "constructor", "toString", "hasOwnProperty"])(
    "treats declared MIME %j as a plain string (no prototype lookup)",
    (declaredMime) => {
      expect(normalizeMime(declaredMime)).toBe(declaredMime.toLowerCase());
      expect(guardWith().inspect(makePng(), { declaredMime })).toMatchObject({
        ok: false,
        code: "MIME_MISMATCH",
        details: { declaredMime: declaredMime.toLowerCase() },
      });
    },
  );

  it("rejects a non-empty declared MIME with an empty base type", () => {
    expect(guardWith().inspect(makePng(), { declaredMime: "; charset=utf-8" })).toMatchObject({
      ok: false,
      code: "MIME_MISMATCH",
      details: { declaredMime: "" },
    });
    expect(
      reachedInspector(guardWith().inspect(makePng(), { declaredMime: "   " }), "image/png"),
    ).toBe(true);
  });

  it("ignores declared MIME when strictMimeMatch is false", () => {
    const v = guardWith({ strictMimeMatch: false }).inspect(makePng(), {
      declaredMime: "image/gif",
    });
    expect(reachedInspector(v, "image/png")).toBe(true);
  });

  it("rejects extension mismatches", () => {
    const v = guardWith().inspect(makePng(), { filename: "photo.jpg" });
    expect(v).toMatchObject({
      ok: false,
      code: "EXTENSION_MISMATCH",
      detectedMime: "image/png",
      details: { extension: "jpg", expected: ["png"] },
    });
    expect(codeOf(guardWith().inspect(makePdf(), { filename: "doc.html" }))).toBe(
      "EXTENSION_MISMATCH",
    );
    expect(codeOf(guardWith().inspect(makeSvg(), { filename: ".htaccess" }))).toBe(
      "EXTENSION_MISMATCH",
    );
  });

  it("accepts canonical extensions case-insensitively, and names without extensions", () => {
    const guard = guardWith();
    expect(reachedInspector(guard.inspect(makeJpeg(), { filename: "a.jpg" }), "image/jpeg")).toBe(
      true,
    );
    expect(reachedInspector(guard.inspect(makeJpeg(), { filename: "a.JPEG" }), "image/jpeg")).toBe(
      true,
    );
    expect(reachedInspector(guard.inspect(makePng(), { filename: "noext" }), "image/png")).toBe(
      true,
    );
  });

  it("ignores extensions when strictExtensionMatch is false", () => {
    const v = guardWith({ strictExtensionMatch: false }).inspect(makePng(), {
      filename: "photo.gif",
    });
    expect(reachedInspector(v, "image/png")).toBe(true);
  });

  it("checks MIME mismatch before extension mismatch", () => {
    const v = guardWith().inspect(makePng(), { filename: "a.gif", declaredMime: "image/gif" });
    expect(codeOf(v)).toBe("MIME_MISMATCH");
  });
});

// ---------------------------------------------------------------------------

describe("pooled Buffer / subarray safety", () => {
  it("sniffs a PNG embedded at a non-zero byteOffset via subarray(17, ...)", () => {
    const sub = embedAt(makePng(), 17);
    expect(sub.byteOffset).toBe(17);
    expect(sniff(sub)).toBe("image/png");
    const v = guardWith().inspect(sub, { filename: "pooled.png", declaredMime: "image/png" });
    expect(v).toEqual({
      ok: true,
      detectedMime: "image/png",
      extension: "png",
      size: makePng().length,
      safeFilename: "pooled.png",
      meta: { width: 1, height: 1, pixels: 1 },
      warnings: [],
    });
  });

  it("sniffs a PNG copied into a pooled Node Buffer", () => {
    const png = makePng();
    // Buffer.from() for small inputs slices from the shared 8 KiB pool.
    const pooled = Buffer.concat([Buffer.alloc(3, 0x00), Buffer.from(png)]).subarray(3);
    expect(pooled.byteOffset).toBeGreaterThan(0);
    expect(guardWith().inspect(pooled)).toMatchObject({ ok: true, meta: { width: 1, height: 1 } });
  });

  it("does not see bytes outside the view (prefix junk must not count)", () => {
    // Put a PNG signature BEFORE the view and garbage inside it.
    const backing = concat(makePng(), utf8("garbage-garbage-garbage"));
    const view = backing.subarray(makePng().length);
    expect(sniff(view)).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------

function mockBlob(size: number, type = "", bytes?: Uint8Array) {
  const arrayBuffer = vi.fn(async () => (bytes ?? new Uint8Array(size)).slice().buffer);
  return { blob: { size, type, arrayBuffer } as unknown as Blob, arrayBuffer };
}

describe("inspectBlob", () => {
  it("rejects an oversized Blob WITHOUT calling arrayBuffer()", async () => {
    const { blob, arrayBuffer } = mockBlob(50 * 1024 * 1024, "image/png");
    const v = await guardWith().inspectBlob(blob);
    expect(codeOf(v)).toBe("FILE_TOO_LARGE");
    expect(arrayBuffer).not.toHaveBeenCalled();
  });

  it("rejects empty and too-small Blobs WITHOUT calling arrayBuffer()", async () => {
    const empty = mockBlob(0);
    expect(codeOf(await guardWith().inspectBlob(empty.blob))).toBe("EMPTY_FILE");
    expect(empty.arrayBuffer).not.toHaveBeenCalled();

    const small = mockBlob(5);
    expect(codeOf(await guardWith({ minBytes: 10 }).inspectBlob(small.blob))).toBe(
      "FILE_TOO_SMALL",
    );
    expect(small.arrayBuffer).not.toHaveBeenCalled();
  });

  it("re-checks the real byte length when Blob.size lies", async () => {
    const { blob, arrayBuffer } = mockBlob(10, "", new Uint8Array(2 * 1024 * 1024));
    const v = await guardWith().inspectBlob(blob);
    expect(arrayBuffer).toHaveBeenCalledOnce();
    expect(codeOf(v)).toBe("FILE_TOO_LARGE");
  });

  it("reads a real Blob and sniffs it", async () => {
    const blob = new Blob([makePng()]);
    const spy = vi.spyOn(blob, "arrayBuffer");
    const v = await guardWith().inspectBlob(blob);
    expect(spy).toHaveBeenCalledOnce();
    expect(v).toMatchObject({ ok: true, detectedMime: "image/png", meta: { width: 1, height: 1 } });
  });

  it("defaults filename to File.name and declaredMime to File.type", async () => {
    const guard = guardWith();
    expect(codeOf(await guard.inspectBlob(new File([makePng()], "../evil.png")))).toBe(
      "UNSAFE_FILENAME",
    );
    expect(
      codeOf(await guard.inspectBlob(new File([makePng()], "a.png", { type: "image/gif" }))),
    ).toBe("MIME_MISMATCH");
    expect(
      codeOf(await guard.inspectBlob(new File([makePng()], "a.gif", { type: "image/png" }))),
    ).toBe("EXTENSION_MISMATCH");
  });

  it("lets an explicit context override File.name / File.type", async () => {
    const file = new File([makePng()], "../evil.png", { type: "image/gif" });
    const v = await guardWith().inspectBlob(file, {
      filename: "fine.png",
      declaredMime: "image/png",
    });
    expect(v).toMatchObject({ ok: true, safeFilename: "fine.png" });
  });

  it("rejects non-Blob input with a TypeError", async () => {
    await expect(guardWith().inspectBlob({} as Blob)).rejects.toThrow(TypeError);
    await expect(
      guardWith().inspectBlob({
        size: -1,
        arrayBuffer: async () => new ArrayBuffer(0),
      } as unknown as Blob),
    ).rejects.toThrow(TypeError);
  });
});

describe("all 7 supported formats — end-to-end acceptance & meta", () => {
  it.each([
    [
      "PNG",
      makePng({ width: 4, height: 3 }),
      "photo.png",
      "image/png",
      "png",
      { width: 4, height: 3, pixels: 12 },
    ],
    [
      "JPEG",
      makeJpeg({ width: 8, height: 6 }),
      "photo.jpeg",
      "image/jpeg",
      "jpeg",
      { width: 8, height: 6, pixels: 48 },
    ],
    [
      "WebP",
      makeWebpVp8L({ width: 5, height: 5 }),
      "img.webp",
      "image/webp",
      "webp",
      { width: 5, height: 5, pixels: 25 },
    ],
    [
      "GIF",
      makeGif({ width: 2, height: 7 }),
      "anim.gif",
      "image/gif",
      "gif",
      { width: 2, height: 7, pixels: 14 },
    ],
    [
      "ZIP",
      makeZip([{ name: "hello.txt", data: utf8("world") }]),
      "bundle.zip",
      "application/zip",
      "zip",
      { zipEntries: 1, zipUncompressedBytes: 5 },
    ],
    ["SVG", makeSvg(), "icon.svg", "image/svg+xml", "svg", {}],
    ["PDF", makePdf(), "report.pdf", "application/pdf", "pdf", {}],
  ] as const)(
    "accepts valid %s and returns accurate meta",
    (_label, bytes, filename, mime, ext, meta) => {
      const v = guardWith().inspect(bytes, { filename, declaredMime: mime });
      expect(v).toEqual({
        ok: true,
        detectedMime: mime,
        extension: ext,
        size: bytes.length,
        safeFilename: filename,
        meta,
        warnings: [],
      });
    },
  );
});
