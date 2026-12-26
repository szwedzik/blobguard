/**
 * Property-based fuzzing (fast-check): random and mutated inputs must never crash a parser,
 * and whatever is accepted must still satisfy the guard's security guarantees.
 *
 * A failing property prints its seed; re-run with `fc.assert(..., { seed, path })` to reproduce.
 */
import * as fc from "fast-check";
import { describe, expect, it } from "vitest";
import { createGuard, type GuardVerdict, type RejectionCode } from "../src/index.js";
import { ALL_MIMES } from "../src/types.js";
import {
  makeGif,
  makeJpeg,
  makePdf,
  makePng,
  makeSvg,
  makeWebpVp8,
  makeZip,
  utf8,
} from "./fixtures.js";

/** Every rejection code; typed as a record so adding or removing a code breaks this file. */
const REJECTION_CODES: Record<RejectionCode, true> = {
  EMPTY_FILE: true,
  FILE_TOO_LARGE: true,
  FILE_TOO_SMALL: true,
  UNSUPPORTED_TYPE: true,
  DISALLOWED_MIME: true,
  MIME_MISMATCH: true,
  EXTENSION_MISMATCH: true,
  UNSAFE_FILENAME: true,
  MALFORMED_FILE: true,
  IMAGE_DIMENSIONS_EXCEEDED: true,
  IMAGE_PIXEL_FLOOD: true,
  TRAILING_DATA_DETECTED: true,
  ZIP_TOO_MANY_ENTRIES: true,
  ZIP_UNCOMPRESSED_TOO_LARGE: true,
  ZIP_BOMB_RATIO: true,
  ZIP_PATH_TRAVERSAL: true,
  ZIP_ENCRYPTED_ENTRY: true,
  ZIP_NESTED_ARCHIVE: true,
  SVG_ACTIVE_CONTENT: true,
  SVG_EXTERNAL_REFERENCE: true,
  SVG_DTD_DISALLOWED: true,
  PDF_ACTIVE_CONTENT: true,
};

const guard = createGuard({ maxBytes: 1024 * 1024, allow: ALL_MIMES });

/** Valid seed file per format, mutated by the fuzzer. */
const SEEDS: ReadonlyArray<readonly [string, Uint8Array]> = [
  ["png", makePng({ width: 4, height: 4 })],
  ["jpeg", makeJpeg({ width: 4, height: 4 })],
  ["gif", makeGif({ width: 4, height: 4, frames: 2 })],
  ["webp", makeWebpVp8({ width: 4, height: 4 })],
  ["zip", makeZip([{ name: "a.txt", data: utf8("hello") }, { name: "dir/b.txt" }])],
  ["svg", makeSvg('<rect width="1" style="fill:url(#g)"/><!-- note --><style>rect{}</style>')],
  ["pdf", makePdf()],
];

/** Assert a verdict has the documented shape: a known code on rejection, a known MIME on acceptance. */
function expectWellFormed(verdict: GuardVerdict, bytes: Uint8Array): void {
  if (verdict.ok) {
    expect(ALL_MIMES).toContain(verdict.detectedMime);
    expect(verdict.size).toBe(bytes.byteLength);
  } else {
    expect(Object.hasOwn(REJECTION_CODES, verdict.code)).toBe(true);
  }
}

/** One byte-level edit: overwrite, insert, delete a range, or truncate. */
const mutationArb = fc.oneof(
  fc.record({ kind: fc.constant("set" as const), at: fc.nat(), value: fc.integer({ max: 255 }) }),
  fc.record({
    kind: fc.constant("insert" as const),
    at: fc.nat(),
    bytes: fc.uint8Array({ maxLength: 16 }),
  }),
  fc.record({
    kind: fc.constant("delete" as const),
    at: fc.nat(),
    length: fc.integer({ min: 1, max: 16 }),
  }),
  fc.record({ kind: fc.constant("truncate" as const), at: fc.nat() }),
);
type Mutation = typeof mutationArb extends fc.Arbitrary<infer T> ? T : never;

/** Apply edits in order; positions wrap around the current length. */
function mutate(seed: Uint8Array, mutations: readonly Mutation[]): Uint8Array {
  let bytes = Array.from(seed);
  for (const mutation of mutations) {
    const at = bytes.length === 0 ? 0 : mutation.at % bytes.length;
    if (mutation.kind === "set" && bytes.length > 0) bytes[at] = Math.abs(mutation.value) % 256;
    else if (mutation.kind === "insert") bytes.splice(at, 0, ...mutation.bytes);
    else if (mutation.kind === "delete") bytes.splice(at, mutation.length);
    else if (mutation.kind === "truncate") bytes = bytes.slice(0, at);
  }
  return Uint8Array.from(bytes);
}

describe("fuzz — parser robustness", () => {
  it("never throws on arbitrary bytes and always returns a well-formed verdict", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 4096 }), (bytes) => {
        expectWellFormed(guard.inspect(bytes), bytes);
      }),
      { numRuns: 500 },
    );
  });

  it.each(SEEDS)("never throws on mutated %s files and is deterministic", (_format, seed) => {
    fc.assert(
      fc.property(fc.array(mutationArb, { minLength: 1, maxLength: 8 }), (mutations) => {
        const bytes = mutate(seed, mutations);
        const first = guard.inspect(bytes);
        expectWellFormed(first, bytes);
        expect(guard.inspect(bytes)).toEqual(first);
      }),
      { numRuns: 300 },
    );
  });
});

describe("fuzz — security guarantees of accepted input", () => {
  it("never accepts a file outside the size limits", () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 1, max: 512 }),
        fc.integer({ min: 0, max: 512 }),
        fc.uint8Array({ maxLength: 1024 }),
        (maxBytes, minBytesSeed, bytes) => {
          const minBytes = minBytesSeed % (maxBytes + 1);
          const verdict = createGuard({ maxBytes, minBytes, allow: ALL_MIMES }).inspect(bytes);
          if (verdict.ok) {
            expect(verdict.size).toBeGreaterThanOrEqual(minBytes);
            expect(verdict.size).toBeLessThanOrEqual(maxBytes);
          }
          if (bytes.byteLength > maxBytes)
            expect(verdict).toMatchObject({ code: "FILE_TOO_LARGE" });
        },
      ),
      { numRuns: 300 },
    );
  });

  /** Filename fragments that attackers combine; any accepted combination must still be safe. */
  const filenameFragmentArb = fc.oneof(
    fc.constantFrom("a", "photo", ".", "..", "/", "\\", ":", ";", " ", "\0", "\u202e", "\u200f"),
    fc.constantFrom("php", "exe", "html", "CON", "nul", "com1", "LPT9", "$DATA", "png"),
    fc.string({
      unit: fc.integer({ min: 0, max: 0xffff }).map((code) => String.fromCharCode(code)),
      maxLength: 3,
    }),
  );

  it("only accepts filenames that are safe to use on disk", () => {
    const png = makePng();
    fc.assert(
      fc.property(fc.array(filenameFragmentArb, { maxLength: 8 }), (fragments) => {
        const filename = `${fragments.join("")}.png`;
        const verdict = guard.inspect(png, { filename });
        if (!verdict.ok) return;
        const safe = verdict.safeFilename ?? "";
        expect(safe.length).toBeGreaterThan(0);
        expect(safe.length).toBeLessThanOrEqual(255);
        for (const forbidden of ["/", "\\", ":", ".."]) expect(safe).not.toContain(forbidden);
        expect(safe.endsWith(".")).toBe(false);
        for (const char of safe) {
          const code = char.codePointAt(0) as number;
          const isControl = code < 0x20 || (code >= 0x7f && code <= 0x9f);
          const isBidi =
            (code >= 0x202a && code <= 0x202e) ||
            (code >= 0x2066 && code <= 0x2069) ||
            code === 0x200e ||
            code === 0x200f ||
            code === 0x061c;
          const isLoneSurrogate = code >= 0xd800 && code <= 0xdfff;
          expect(isControl || isBidi || isLoneSurrogate).toBe(false);
        }
        const stem = (safe.split(".")[0] ?? "").trimEnd().toUpperCase();
        expect(/^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/.test(stem)).toBe(false);
      }),
      { numRuns: 1000 },
    );
  });

  /** ZIP entry-name fragments used for Zip Slip. */
  const zipNameFragmentArb = fc.constantFrom(
    "a",
    "b.txt",
    "..",
    ".",
    "/",
    "\\",
    "C:",
    "c:",
    "\0",
    " ",
  );

  it("never accepts a ZIP entry that could escape the extraction directory", () => {
    fc.assert(
      fc.property(
        fc.array(zipNameFragmentArb, { minLength: 1, maxLength: 6 }),
        fc.integer({ min: 0, max: 0xffff_ffff }),
        fc.integer({ min: 0, max: 0xffff }),
        (fragments, externalAttributes, versionMadeBy) => {
          const name = fragments.join("");
          const zip = makeZip([{ name, data: utf8("x"), externalAttributes, versionMadeBy }]);
          const verdict = guard.inspect(zip);
          if (!verdict.ok) return;
          const segments = name.split(/[/\\]/);
          expect(segments).not.toContain("..");
          expect(name.startsWith("/") || name.startsWith("\\")).toBe(false);
          expect(/^[A-Za-z]:/.test(name)).toBe(false);
          expect(name).not.toContain("\0");
          const unixFileType = (externalAttributes >>> 16) & 0o170000;
          expect(unixFileType).not.toBe(0o120000); // S_IFLNK: symlink entries must be rejected
        },
      ),
      { numRuns: 1000 },
    );
  });
});
