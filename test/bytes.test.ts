import { describe, expect, it } from "vitest";
import {
  LoopGuard,
  MalformedError,
  ascii,
  inBounds,
  indexOfBytes,
  lastIndexOfBytes,
  matchAscii,
  matchAsciiCI,
  readAscii,
  u16be,
  u16le,
  u24le,
  u32be,
  u32le,
  u8,
  viewOf,
} from "../src/bytes.js";
import { DEFAULTS, MIME_EXTENSIONS, ALL_MIMES } from "../src/types.js";

describe("viewOf", () => {
  it("respects byteOffset/byteLength of subarray views", () => {
    const backing = new Uint8Array(64);
    for (let i = 0; i < backing.length; i++) backing[i] = i;
    const sub = backing.subarray(17, 25);
    const view = viewOf(sub);
    expect(view.byteOffset).toBe(17);
    expect(view.byteLength).toBe(8);
    expect(u8(view, 0)).toBe(17);
    expect(() => u8(view, 8)).toThrow(MalformedError);
  });

  it("respects byteOffset of pooled Node Buffers", () => {
    const buf = Buffer.from([0xde, 0xad, 0xbe, 0xef]); // small Buffers come from the shared pool
    const view = viewOf(buf);
    expect(u32be(view, 0)).toBe(0xdeadbeef);
  });
});

describe("integer readers", () => {
  const view = viewOf(new Uint8Array([0x01, 0x02, 0x03, 0x04, 0x05]));

  it("reads big- and little-endian values", () => {
    expect(u16be(view, 0)).toBe(0x0102);
    expect(u16le(view, 0)).toBe(0x0201);
    expect(u24le(view, 0)).toBe(0x030201);
    expect(u32be(view, 1)).toBe(0x02030405);
    expect(u32le(view, 1)).toBe(0x05040302);
  });

  it("throws MalformedError on out-of-bounds, negative, or non-integer offsets", () => {
    expect(() => u32be(view, 2)).toThrow(MalformedError);
    expect(() => u16le(view, 4)).toThrow(MalformedError);
    expect(() => u8(view, -1)).toThrow(MalformedError);
    expect(() => u8(view, 0.5)).toThrow(MalformedError);
    expect(() => u8(view, Number.NaN)).toThrow(MalformedError);
  });
});

describe("inBounds", () => {
  it("handles edges and overflow-ish values", () => {
    expect(inBounds(10, 0, 10)).toBe(true);
    expect(inBounds(10, 10, 0)).toBe(true);
    expect(inBounds(10, 10, 1)).toBe(false);
    expect(inBounds(10, 5, Number.MAX_SAFE_INTEGER)).toBe(false);
    expect(inBounds(10, -1, 1)).toBe(false);
    expect(inBounds(10, 0, -1)).toBe(false);
  });
});

describe("ASCII helpers", () => {
  const bytes = ascii("Hello <SVG> World");

  it("matches exact and case-insensitive ASCII", () => {
    expect(matchAscii(bytes, 0, "Hello")).toBe(true);
    expect(matchAscii(bytes, 0, "hello")).toBe(false);
    expect(matchAsciiCI(bytes, 6, "<svg>")).toBe(true);
    expect(matchAscii(bytes, 15, "World")).toBe(false); // out of bounds => false, not throw
  });

  it("reads ASCII with bounds checks", () => {
    expect(readAscii(bytes, 6, 5)).toBe("<SVG>");
    expect(() => readAscii(bytes, 15, 5)).toThrow(MalformedError);
  });

  it("rejects non-ASCII input to ascii()", () => {
    expect(() => ascii("żółw")).toThrow(TypeError);
  });

  it("searches forward and backward", () => {
    const hay = ascii("abcXYZabcXYZ");
    expect(indexOfBytes(hay, ascii("XYZ"))).toBe(3);
    expect(indexOfBytes(hay, ascii("XYZ"), 4)).toBe(9);
    expect(indexOfBytes(hay, ascii("XYZ"), 4, 11)).toBe(-1);
    expect(lastIndexOfBytes(hay, ascii("abc"))).toBe(6);
    expect(lastIndexOfBytes(hay, ascii("abc"), 5)).toBe(0);
    expect(lastIndexOfBytes(hay, ascii("abc"), 5, 1)).toBe(-1);
    expect(indexOfBytes(hay, ascii("nope"))).toBe(-1);
  });
});

describe("LoopGuard", () => {
  it("throws when the cursor does not advance", () => {
    const loop = new LoopGuard(10, "test");
    loop.step(0, 4);
    expect(() => loop.step(4, 4)).toThrow(MalformedError);
  });

  it("throws when the cursor moves backwards", () => {
    const loop = new LoopGuard(10, "test");
    expect(() => loop.step(8, 2)).toThrow(/did not advance/);
  });

  it("throws when the iteration cap is exceeded", () => {
    const loop = new LoopGuard(3, "test");
    loop.step(0, 1);
    loop.step(1, 2);
    loop.step(2, 3);
    expect(() => loop.step(3, 4)).toThrow(/Too many/);
  });
});

describe("types defaults", () => {
  it("exposes spec defaults", () => {
    expect(DEFAULTS.minBytes).toBe(1);
    expect(DEFAULTS.image.maxPixels).toBe(25_000_000);
    expect(DEFAULTS.zip.maxUncompressedBytes).toBe(50 * 1024 * 1024);
    expect(ALL_MIMES).toHaveLength(7);
    expect(MIME_EXTENSIONS["image/jpeg"]).toEqual(["jpg", "jpeg"]);
  });
});
