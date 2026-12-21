import { describe, expect, it } from "vitest";
import { createGuard, type GuardPolicy, type GuardVerdict } from "../src/index.js";
import {
  PNG_SIGNATURE,
  anmfChunk,
  concat,
  fctlChunk,
  jpegSegment,
  makeGif,
  makeAnimatedWebp,
  makeJpeg,
  makePng,
  makeWebpVp8,
  makeWebpVp8L,
  makeWebpVp8X,
  makeZip,
  pngChunk,
  riffChunk,
  riffWebp,
  u16le,
  u24le,
  u32be,
  utf8,
  vp8Payload,
  vp8lPayload,
} from "./fixtures.js";

type ImagePolicy = NonNullable<GuardPolicy["image"]>;

function inspect(bytes: Uint8Array, image: ImagePolicy = {}): GuardVerdict {
  return createGuard({
    maxBytes: 10 * 1024 * 1024,
    allow: ["image/png", "image/jpeg", "image/webp", "image/gif"],
    image,
  }).inspect(bytes);
}

const codeOf = (v: GuardVerdict) => (v.ok ? "OK" : v.code);
const strict: ImagePolicy = { rejectTrailingData: true };

/** Timed runs per measurement; the fastest is reported so CI scheduling noise cannot fail a budget. */
const TIMED_RUNS = 5;

/**
 * Run `fn` once to warm up the JIT, then {@link TIMED_RUNS} more times.
 *
 * @param fn - Operation to measure.
 * @returns The last result and the fastest run in milliseconds. Budgets catch runaway loops
 *   (seconds), not small slowdowns, so the minimum is the stable signal.
 */
function timed<T>(fn: () => T): { result: T; ms: number } {
  let result = fn();
  let fastestMs = Number.POSITIVE_INFINITY;
  for (let run = 0; run < TIMED_RUNS; run++) {
    const start = performance.now();
    result = fn();
    fastestMs = Math.min(fastestMs, performance.now() - start);
  }
  return { result, ms: fastestMs };
}

/** Every strict prefix of `bytes` (from `from` up to length - 1). */
function* prefixes(bytes: Uint8Array, from = 1): Generator<Uint8Array> {
  for (let n = from; n < bytes.length; n++) yield bytes.subarray(0, n);
}

// ---------------------------------------------------------------------------
// PNG
// ---------------------------------------------------------------------------

describe("PNG", () => {
  it("accepts a valid minimal 1x1 PNG with accurate meta", () => {
    expect(inspect(makePng())).toEqual({
      ok: true,
      detectedMime: "image/png",
      extension: "png",
      size: makePng().length,
      meta: { width: 1, height: 1, pixels: 1 },
      warnings: [],
    });
  });

  it("reports width/height/pixels for larger dimensions", () => {
    expect(inspect(makePng({ width: 640, height: 480 }))).toMatchObject({
      ok: true,
      meta: { width: 640, height: 480, pixels: 307_200 },
    });
  });

  it("rejects a 65535x65535 pixel flood (<100 bytes) with IMAGE_PIXEL_FLOOD", () => {
    const flood = makePng({ width: 65535, height: 65535 });
    expect(flood.length).toBeLessThan(100);
    expect(inspect(flood)).toMatchObject({
      ok: false,
      code: "IMAGE_PIXEL_FLOOD",
      detectedMime: "image/png",
      details: { width: 65535, height: 65535, pixels: 65535 * 65535 },
    });
  });

  it("enforces maxWidth / maxHeight with IMAGE_DIMENSIONS_EXCEEDED", () => {
    expect(codeOf(inspect(makePng({ width: 9000, height: 10 })))).toBe("IMAGE_DIMENSIONS_EXCEEDED");
    expect(codeOf(inspect(makePng({ width: 10, height: 9000 })))).toBe("IMAGE_DIMENSIONS_EXCEEDED");
    expect(codeOf(inspect(makePng({ width: 200, height: 10 }), { maxWidth: 100 }))).toBe(
      "IMAGE_DIMENSIONS_EXCEEDED",
    );
  });

  it("enforces a custom maxPixels", () => {
    expect(codeOf(inspect(makePng({ width: 100, height: 100 }), { maxPixels: 9_999 }))).toBe(
      "IMAGE_PIXEL_FLOOD",
    );
    expect(codeOf(inspect(makePng({ width: 100, height: 100 }), { maxPixels: 10_000 }))).toBe("OK");
  });

  it.each([
    ["zero width", makePng({ width: 0, height: 1 })],
    ["zero height", makePng({ width: 1, height: 0 })],
    ["width > 2^31-1", makePng({ ihdrData: concat(u32be(0xffffffff), u32be(1), [8, 2, 0, 0, 0]) })],
    ["IHDR length 12", makePng({ ihdrData: concat(u32be(1), u32be(1), [8, 2, 0, 0]) })],
    ["first chunk not IHDR", makePng({ firstChunkType: "tEXt" })],
    ["missing IEND", makePng({ omitIend: true })],
    [
      "duplicate IHDR",
      makePng({ extraChunks: [pngChunk("IHDR", concat(u32be(1), u32be(1), [8, 2, 0, 0, 0]))] }),
    ],
    ["non-empty IEND", concat(makePng({ omitIend: true }), pngChunk("IEND", [1]))],
    [
      "no IDAT",
      concat(
        PNG_SIGNATURE,
        pngChunk("IHDR", concat(u32be(1), u32be(1), [8, 2, 0, 0, 0])),
        pngChunk("IEND"),
      ),
    ],
    ["invalid chunk type bytes", makePng({ extraChunks: [pngChunk("t\u0001Xt", [1, 2, 3])] })],
    [
      "chunk length overflow",
      concat(
        makePng({ omitIend: true }).subarray(0, 33),
        u32be(0xffffffff),
        utf8("IDAT"),
        new Uint8Array(8),
      ),
    ],
    [
      "chunk length past EOF",
      concat(
        makePng({ omitIend: true }).subarray(0, 33),
        u32be(1000),
        utf8("IDAT"),
        new Uint8Array(8),
      ),
    ],
  ])("rejects %s with MALFORMED_FILE", (_label, bytes) => {
    expect(codeOf(inspect(bytes))).toBe("MALFORMED_FILE");
  });

  it("rejects EVERY truncated prefix with MALFORMED_FILE", () => {
    for (const prefix of prefixes(makePng({ width: 4, height: 4 }), 8)) {
      expect(codeOf(inspect(prefix)), `prefix length ${prefix.length}`).toBe("MALFORMED_FILE");
    }
  });

  it("caps the chunk walk (>2048 chunks) with MALFORMED_FILE", () => {
    const chunks = Array.from({ length: 2100 }, () => pngChunk("tEXt"));
    const { result, ms } = timed(() => inspect(makePng({ extraChunks: chunks })));
    expect(result).toMatchObject({
      ok: false,
      code: "MALFORMED_FILE",
      message: expect.stringContaining("Too many"),
    });
    expect(ms).toBeLessThan(50);
  });

  it("warns about trailing data by default and rejects it when rejectTrailingData is true", () => {
    const withTrailer = makePng({ trailing: utf8("<?php system($_GET[0]); ?>") });
    const lenient = inspect(withTrailer);
    expect(lenient.ok).toBe(true);
    expect(lenient.ok && lenient.warnings[0]).toMatch(/26 bytes of trailing data after PNG IEND/);
    expect(inspect(withTrailer, strict)).toMatchObject({
      ok: false,
      code: "TRAILING_DATA_DETECTED",
      details: { trailingBytes: 26 },
    });
  });

  it("detects a PNG+ZIP polyglot when rejectTrailingData is true", () => {
    const polyglot = concat(makePng(), makeZip([{ name: "payload.php", data: utf8("<?php ?>") }]));
    expect(codeOf(inspect(polyglot, strict))).toBe("TRAILING_DATA_DETECTED");
  });
});

// ---------------------------------------------------------------------------
// JPEG
// ---------------------------------------------------------------------------

describe("JPEG", () => {
  it.each([
    ["SOF0 baseline", 0xc0],
    ["SOF1 extended", 0xc1],
    ["SOF2 progressive", 0xc2],
  ])("accepts a valid %s JPEG with accurate meta", (_label, sof) => {
    const jpeg = makeJpeg({ width: 640, height: 480, sof });
    expect(inspect(jpeg)).toEqual({
      ok: true,
      detectedMime: "image/jpeg",
      extension: "jpg",
      size: jpeg.length,
      meta: { width: 640, height: 480, pixels: 307_200 },
      warnings: [],
    });
    // Full walk through SOS entropy data (stuffed 0xFF00 + RST) to EOI.
    expect(inspect(jpeg, strict)).toMatchObject({ ok: true, meta: { width: 640, height: 480 } });
  });

  it("rejects a 65535x65535 pixel flood with IMAGE_PIXEL_FLOOD", () => {
    expect(codeOf(inspect(makeJpeg({ width: 65535, height: 65535 })))).toBe("IMAGE_PIXEL_FLOOD");
  });

  it("enforces dimensions for non-baseline SOF variants too (e.g. arithmetic SOF9)", () => {
    expect(codeOf(inspect(makeJpeg({ width: 65535, height: 65535, sof: 0xc9 })))).toBe(
      "IMAGE_PIXEL_FLOOD",
    );
    expect(codeOf(inspect(makeJpeg({ width: 9000, height: 1, sof: 0xc3 })))).toBe(
      "IMAGE_DIMENSIONS_EXCEEDED",
    );
  });

  it("enforces maxWidth / maxHeight", () => {
    expect(codeOf(inspect(makeJpeg({ width: 8193, height: 1 })))).toBe("IMAGE_DIMENSIONS_EXCEEDED");
    expect(codeOf(inspect(makeJpeg({ width: 50, height: 50 }), { maxHeight: 49 }))).toBe(
      "IMAGE_DIMENSIONS_EXCEEDED",
    );
  });

  it("rejects a zero-length segment with MALFORMED_FILE in < 50 ms", () => {
    const bytes = concat([0xff, 0xd8], [0xff, 0xe0, 0x00, 0x00], new Uint8Array(64));
    const { result, ms } = timed(() => inspect(bytes));
    expect(codeOf(result)).toBe("MALFORMED_FILE");
    expect(ms).toBeLessThan(50);
  });

  it("rejects a segment length of 1 with MALFORMED_FILE", () => {
    expect(
      codeOf(inspect(concat([0xff, 0xd8], [0xff, 0xe1, 0x00, 0x01], new Uint8Array(16)))),
    ).toBe("MALFORMED_FILE");
  });

  it("caps a looping chain of empty segments with MALFORMED_FILE in < 50 ms", () => {
    const loop = Array.from({ length: 5000 }, () => jpegSegment(0xfe)); // empty COM segments
    const bytes = concat([0xff, 0xd8], ...loop);
    const { result, ms } = timed(() => inspect(bytes));
    expect(result).toMatchObject({
      ok: false,
      code: "MALFORMED_FILE",
      message: expect.stringContaining("Too many"),
    });
    expect(ms).toBeLessThan(50);
  });

  it("handles an endless run of 0xFF fill bytes in < 50 ms", () => {
    const bytes = concat([0xff, 0xd8], new Uint8Array(100_000).fill(0xff));
    const { result, ms } = timed(() => inspect(bytes));
    expect(codeOf(result)).toBe("MALFORMED_FILE");
    expect(ms).toBeLessThan(50);
  });

  it.each([
    ["zero width", makeJpeg({ width: 0, height: 10 })],
    ["zero height", makeJpeg({ width: 10, height: 0 })],
    ["missing SOF", makeJpeg({ omitSof: true })],
    ["segment past EOF", concat([0xff, 0xd8], [0xff, 0xe0, 0x10, 0x00], new Uint8Array(16))],
    ["second SOI", concat([0xff, 0xd8, 0xff, 0xd8], makeJpeg().subarray(2))],
    // SOI (2) + APP0 (18) = 20 bytes, then garbage where the next marker should be.
    [
      "garbage instead of marker",
      concat(makeJpeg().subarray(0, 20), [0x12, 0x34], makeJpeg().subarray(20)),
    ],
    ["stuffed byte outside scan", concat([0xff, 0xd8, 0xff, 0x00], makeJpeg().subarray(2))],
    ["SOF too short", concat([0xff, 0xd8], jpegSegment(0xc0, [8, 0, 1, 0]), [0xff, 0xd9])],
    ["EOI before SOF", concat([0xff, 0xd8, 0xff, 0xd9])],
  ])("rejects %s with MALFORMED_FILE", (_label, bytes) => {
    expect(codeOf(inspect(bytes))).toBe("MALFORMED_FILE");
  });

  it("rejects EVERY truncated prefix with MALFORMED_FILE when walking to EOI", () => {
    for (const prefix of prefixes(makeJpeg({ width: 8, height: 8 }), 3)) {
      expect(codeOf(inspect(prefix, strict)), `prefix length ${prefix.length}`).toBe(
        "MALFORMED_FILE",
      );
    }
  });

  it("rejects multiple SOF markers when walking to EOI", () => {
    const sof = jpegSegment(0xc0, concat([8], [0, 1], [0, 1], [1, 0x01, 0x11, 0x00]));
    expect(codeOf(inspect(makeJpeg({ extraSegments: [sof] }), strict))).toBe("MALFORMED_FILE");
  });

  it("rejects a missing EOI when walking to EOI", () => {
    expect(codeOf(inspect(makeJpeg({ omitEoi: true }), strict))).toBe("MALFORMED_FILE");
  });

  it("detects trailing data after EOI only when rejectTrailingData is true", () => {
    const polyglot = makeJpeg({ trailing: makeZip([{ name: "x.txt" }]) });
    expect(codeOf(inspect(polyglot))).toBe("OK");
    expect(inspect(polyglot, strict)).toMatchObject({ ok: false, code: "TRAILING_DATA_DETECTED" });
  });
});

// ---------------------------------------------------------------------------
// WebP
// ---------------------------------------------------------------------------

describe("WebP", () => {
  it.each([
    ["VP8 (lossy)", makeWebpVp8({ width: 320, height: 240 }), 320, 240],
    ["VP8L (lossless)", makeWebpVp8L({ width: 300, height: 200 }), 300, 200],
    ["VP8X (extended)", makeWebpVp8X({ width: 800, height: 600 }), 800, 600],
    ["VP8L 1x1", makeWebpVp8L(), 1, 1],
  ])("accepts a valid %s WebP with accurate meta", (_label, bytes, width, height) => {
    expect(inspect(bytes)).toEqual({
      ok: true,
      detectedMime: "image/webp",
      extension: "webp",
      size: bytes.length,
      meta: { width, height, pixels: width * height },
      warnings: [],
    });
    expect(codeOf(inspect(bytes, strict))).toBe("OK");
  });

  it("rejects pixel floods in each bitstream format", () => {
    expect(codeOf(inspect(makeWebpVp8X({ width: 65535, height: 65535 })))).toBe(
      "IMAGE_PIXEL_FLOOD",
    );
    expect(codeOf(inspect(makeWebpVp8L({ width: 16384, height: 16384 })))).toBe(
      "IMAGE_PIXEL_FLOOD",
    );
    expect(codeOf(inspect(makeWebpVp8({ width: 16383, height: 16383 })))).toBe("IMAGE_PIXEL_FLOOD");
  });

  it("enforces maxWidth / maxHeight (24-bit VP8X canvas)", () => {
    expect(codeOf(inspect(makeWebpVp8X({ width: 0x1000000, height: 1 })))).toBe(
      "IMAGE_DIMENSIONS_EXCEEDED",
    );
    expect(codeOf(inspect(makeWebpVp8L({ width: 10, height: 9000 })))).toBe(
      "IMAGE_DIMENSIONS_EXCEEDED",
    );
  });

  it("checks nested frame dimensions, not just the VP8X canvas", () => {
    const tinyCanvas = concat([0, 0, 0, 0], u24le(0), u24le(0)); // 1x1
    const sneaky = riffWebp(
      riffChunk("VP8X", tinyCanvas),
      riffChunk("VP8L", vp8lPayload(16384, 16384)),
    );
    expect(codeOf(inspect(sneaky))).toBe("IMAGE_PIXEL_FLOOD");

    const anmf = concat(u24le(0), u24le(0), u24le(9999), u24le(0), u24le(100), [0]);
    const animated = riffWebp(
      riffChunk("VP8X", concat([0x02, 0, 0, 0], u24le(0), u24le(0))),
      riffChunk("ANMF", anmf),
    );
    expect(codeOf(inspect(animated))).toBe("IMAGE_DIMENSIONS_EXCEEDED");
  });

  it.each([
    [
      "VP8 bad start code",
      riffWebp(
        riffChunk("VP8 ", concat(vp8Payload(1, 1).subarray(0, 3), [0, 0, 0], new Uint8Array(14))),
      ),
    ],
    ["VP8 non-keyframe", riffWebp(riffChunk("VP8 ", concat([0x01], vp8Payload(1, 1).subarray(1))))],
    ["VP8 chunk too small", riffWebp(riffChunk("VP8 ", [0, 0, 0, 0x9d]))],
    ["VP8 zero width", makeWebpVp8({ width: 0, height: 10 })],
    [
      "VP8L bad signature",
      riffWebp(riffChunk("VP8L", concat([0x2e], vp8lPayload(1, 1).subarray(1)))),
    ],
    [
      "VP8L bad version",
      riffWebp(riffChunk("VP8L", concat([0x2f], [0, 0, 0, 0x20], new Uint8Array(4)))),
    ],
    ["unknown first chunk", riffWebp(riffChunk("ABCD", new Uint8Array(10)))],
    ["RIFF size too small", concat(utf8("RIFF"), [4, 0, 0, 0], utf8("WEBP"), new Uint8Array(16))],
    ["RIFF size past EOF", concat(utf8("RIFF"), [0xff, 0xff, 0, 0], makeWebpVp8L().subarray(8))],
    [
      "chunk size past RIFF end",
      riffWebp(riffChunk("VP8L", vp8lPayload(1, 1)), concat(utf8("EXIF"), [0xff, 0, 0, 0])),
    ],
    [
      "duplicate VP8X",
      riffWebp(riffChunk("VP8X", new Uint8Array(10)), riffChunk("VP8X", new Uint8Array(10))),
    ],
  ])("rejects %s with MALFORMED_FILE", (_label, bytes) => {
    expect(codeOf(inspect(bytes))).toBe("MALFORMED_FILE");
  });

  it("rejects EVERY truncated prefix with MALFORMED_FILE", () => {
    for (const bytes of [makeWebpVp8(), makeWebpVp8L(), makeWebpVp8X()]) {
      for (const prefix of prefixes(bytes, 12)) {
        expect(codeOf(inspect(prefix)), `prefix length ${prefix.length}`).toBe("MALFORMED_FILE");
      }
    }
  });

  it("caps the chunk walk (>2048 chunks) with MALFORMED_FILE", () => {
    const filler = Array.from({ length: 2100 }, () => riffChunk("JUNK", []));
    const bytes = riffWebp(riffChunk("VP8X", new Uint8Array(10)), ...filler);
    expect(inspect(bytes)).toMatchObject({
      ok: false,
      code: "MALFORMED_FILE",
      message: expect.stringContaining("Too many"),
    });
  });

  it("warns about / rejects data after the RIFF container", () => {
    const polyglot = concat(makeWebpVp8L(), utf8("<script>alert(1)</script>"));
    const lenient = inspect(polyglot);
    expect(lenient.ok && lenient.warnings).toEqual([
      "25 bytes of trailing data after WebP RIFF container",
    ]);
    expect(codeOf(inspect(polyglot, strict))).toBe("TRAILING_DATA_DETECTED");
  });
});

// ---------------------------------------------------------------------------
// GIF
// ---------------------------------------------------------------------------

describe("GIF", () => {
  it.each(["87a", "89a"] as const)("accepts a valid GIF%s with accurate meta", (version) => {
    const gif = makeGif({ width: 32, height: 16, version });
    expect(inspect(gif)).toEqual({
      ok: true,
      detectedMime: "image/gif",
      extension: "gif",
      size: gif.length,
      meta: { width: 32, height: 16, pixels: 512 },
      warnings: [],
    });
  });

  it("rejects a 65535x65535 pixel flood with IMAGE_PIXEL_FLOOD", () => {
    expect(codeOf(inspect(makeGif({ width: 65535, height: 65535 })))).toBe("IMAGE_PIXEL_FLOOD");
  });

  it("enforces maxWidth / maxHeight", () => {
    expect(codeOf(inspect(makeGif({ width: 9000, height: 10 })))).toBe("IMAGE_DIMENSIONS_EXCEEDED");
  });

  it("checks frame dimensions, not just the logical screen", () => {
    const gif = makeGif({ width: 1, height: 1 });
    // Patch the image descriptor's width (offset 13 + GCT(6) + 5) to 9000.
    const patched = gif.slice();
    patched.set(u16le(9000), 13 + 6 + 5);
    expect(codeOf(inspect(patched))).toBe("IMAGE_DIMENSIONS_EXCEEDED");
  });

  it.each([
    ["zero width", makeGif({ width: 0, height: 1 })],
    ["zero height", makeGif({ width: 1, height: 0 })],
    ["header only", utf8("GIF89a")],
    ["GIF89a;<?php webshell", utf8("GIF89a;<?php system($_GET['c']); ?>")],
    ["truncated oversized header", makeGif({ width: 65535, height: 65535 }).subarray(0, 13)],
    ["missing trailer", makeGif().subarray(0, makeGif().length - 1)],
    ["unknown block", concat(makeGif().subarray(0, 19), [0x99], makeGif().subarray(19))],
    ["no image data", concat(makeGif().subarray(0, 19), [0x3b])],
  ])("rejects %s with MALFORMED_FILE", (_label, bytes) => {
    expect(codeOf(inspect(bytes))).toBe("MALFORMED_FILE");
  });

  it("rejects EVERY truncated prefix with MALFORMED_FILE", () => {
    for (const prefix of prefixes(makeGif({ width: 4, height: 4 }), 6)) {
      expect(codeOf(inspect(prefix)), `prefix length ${prefix.length}`).toBe("MALFORMED_FILE");
    }
  });

  it("warns about / rejects data after the trailer", () => {
    const polyglot = makeGif({ trailing: utf8("PK\u0003\u0004payload") });
    const lenient = inspect(polyglot);
    expect(lenient.ok && lenient.warnings[0]).toMatch(/trailing data after GIF trailer/);
    expect(codeOf(inspect(polyglot, strict))).toBe("TRAILING_DATA_DETECTED");
  });
});

// ---------------------------------------------------------------------------
// Regression: full JPEG walk, animation frame limits, overflow-safe pixel math
// ---------------------------------------------------------------------------

describe("JPEG — always walks to EOI (default rejectTrailingData: false)", () => {
  it("rejects multiple SOF markers under the default policy", () => {
    const sof = jpegSegment(0xc0, concat([8], [0, 1], [0, 1], [1, 0x01, 0x11, 0x00]));
    expect(codeOf(inspect(makeJpeg({ extraSegments: [sof] })))).toBe("MALFORMED_FILE");
  });

  it("rejects a JPEG truncated before EOI under the default policy", () => {
    expect(codeOf(inspect(makeJpeg({ omitEoi: true })))).toBe("MALFORMED_FILE");
    const full = makeJpeg({ width: 8, height: 8 });
    expect(codeOf(inspect(full.subarray(0, full.length - 4)))).toBe("MALFORMED_FILE");
  });

  it("rejects EOI without any SOS scan", () => {
    const sof = jpegSegment(0xc0, concat([8], [0, 1], [0, 1], [1, 0x01, 0x11, 0x00]));
    expect(codeOf(inspect(concat([0xff, 0xd8], sof, [0xff, 0xd9])))).toBe("MALFORMED_FILE");
  });

  it("reports trailing data after EOI as a warning under the default policy", () => {
    const polyglot = makeJpeg({ trailing: utf8("PK\u0003\u0004payload") });
    expect(inspect(polyglot)).toMatchObject({
      ok: true,
      warnings: ["11 bytes of trailing data after JPEG EOI"],
    });
  });
});

describe("Animated images — per-frame and cumulative pixel limits", () => {
  it("accepts a valid animated WebP and checks every ANMF bitstream", () => {
    const frame = anmfChunk(8, 8, riffChunk("ALPH", [0]), riffChunk("VP8L", vp8lPayload(8, 8)));
    expect(inspect(makeAnimatedWebp(8, 8, frame, frame))).toMatchObject({
      ok: true,
      meta: { width: 8, height: 8 },
    });
  });

  it("rejects an ANMF frame hiding an oversized VP8L bitstream", () => {
    const frame = anmfChunk(1, 1, riffChunk("VP8L", vp8lPayload(16384, 16384)));
    expect(codeOf(inspect(makeAnimatedWebp(1, 1, frame)))).toBe("IMAGE_PIXEL_FLOOD");
  });

  it("rejects an ANMF frame hiding an oversized VP8 bitstream", () => {
    const frame = anmfChunk(1, 1, riffChunk("VP8 ", vp8Payload(9000, 1)));
    expect(codeOf(inspect(makeAnimatedWebp(1, 1, frame)))).toBe("IMAGE_DIMENSIONS_EXCEEDED");
  });

  it.each([
    [
      "bitstream larger than its frame",
      makeAnimatedWebp(4, 4, anmfChunk(4, 4, riffChunk("VP8L", vp8lPayload(8, 8)))),
    ],
    [
      "ANMF frame without a bitstream",
      makeAnimatedWebp(4, 4, anmfChunk(4, 4, riffChunk("ALPH", [0]))),
    ],
    ["VP8X container without any image chunk", makeAnimatedWebp(4, 4)],
    [
      "truncated ANMF sub-chunk",
      makeAnimatedWebp(
        4,
        4,
        riffChunk("ANMF", concat(new Uint8Array(16), "VP8L", [0xff, 0, 0, 0])),
      ),
    ],
  ])("rejects WebP %s with MALFORMED_FILE", (_label, bytes) => {
    expect(codeOf(inspect(bytes))).toBe("MALFORMED_FILE");
  });

  it("rejects an animated WebP whose frames exceed the cumulative pixel budget", () => {
    const frame = anmfChunk(10, 10, riffChunk("VP8L", vp8lPayload(10, 10)));
    const within = makeAnimatedWebp(10, 10, ...Array.from({ length: 16 }, () => frame));
    const flood = makeAnimatedWebp(10, 10, ...Array.from({ length: 17 }, () => frame));
    expect(codeOf(inspect(within, { maxPixels: 100 }))).toBe("OK");
    expect(inspect(flood, { maxPixels: 100 })).toMatchObject({
      ok: false,
      code: "IMAGE_PIXEL_FLOOD",
      details: { totalPixels: 1700, maxTotalPixels: 1600 },
    });
  });

  it("rejects an animated GIF whose frames exceed the cumulative pixel budget", () => {
    expect(
      codeOf(inspect(makeGif({ width: 10, height: 10, frames: 16 }), { maxPixels: 100 })),
    ).toBe("OK");
    expect(
      codeOf(inspect(makeGif({ width: 10, height: 10, frames: 17 }), { maxPixels: 100 })),
    ).toBe("IMAGE_PIXEL_FLOOD");
  });

  it("accepts a valid APNG and rejects an oversized fcTL frame", () => {
    const actl = pngChunk("acTL", concat(u32be(1), u32be(0)));
    expect(codeOf(inspect(makePng({ extraChunks: [actl, fctlChunk(1, 1)] })))).toBe("OK");
    expect(codeOf(inspect(makePng({ extraChunks: [actl, fctlChunk(65535, 65535)] })))).toBe(
      "IMAGE_PIXEL_FLOOD",
    );
    expect(codeOf(inspect(makePng({ extraChunks: [actl, fctlChunk(9000, 1)] })))).toBe(
      "IMAGE_DIMENSIONS_EXCEEDED",
    );
  });

  it("rejects APNG fcTL frames exceeding the cumulative pixel budget", () => {
    const frames = (count: number) =>
      Array.from({ length: count }, (_, index) => fctlChunk(10, 10, index));
    expect(
      codeOf(
        inspect(makePng({ width: 10, height: 10, extraChunks: frames(16) }), { maxPixels: 100 }),
      ),
    ).toBe("OK");
    expect(
      codeOf(
        inspect(makePng({ width: 10, height: 10, extraChunks: frames(17) }), { maxPixels: 100 }),
      ),
    ).toBe("IMAGE_PIXEL_FLOOD");
  });

  it("rejects malformed APNG fcTL chunks", () => {
    expect(codeOf(inspect(makePng({ extraChunks: [pngChunk("fcTL", new Uint8Array(20))] })))).toBe(
      "MALFORMED_FILE",
    );
    expect(codeOf(inspect(makePng({ extraChunks: [fctlChunk(0x80000000, 1)] })))).toBe(
      "MALFORMED_FILE",
    );
    expect(codeOf(inspect(makePng({ extraChunks: [fctlChunk(0, 1)] })))).toBe("MALFORMED_FILE");
  });
});

describe("Pixel math — exact beyond 2^53", () => {
  it("rejects a PNG whose exact pixel count exceeds maxPixels even when float math rounds down", () => {
    // 2147483645 × 8388609 = 18014400631799805 exactly, but evaluates to 18014400631799804 in float64.
    const huge = { maxWidth: 2 ** 31, maxHeight: 2 ** 31, maxPixels: 18014400631799804 };
    expect(2147483645 * 8388609).toBe(huge.maxPixels);
    expect(codeOf(inspect(makePng({ width: 2147483645, height: 8388609 }), huge))).toBe(
      "IMAGE_PIXEL_FLOOD",
    );
  });

  it("rejects 2^31 - 1 square PNG dimensions as a pixel flood", () => {
    expect(codeOf(inspect(makePng({ width: 2 ** 31 - 1, height: 2 ** 31 - 1 })))).toBe(
      "IMAGE_PIXEL_FLOOD",
    );
  });
});
