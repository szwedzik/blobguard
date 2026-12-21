/**
 * JPEG inspector: bounded marker walk, SOF dimension extraction, optional
 * trailing-data detection after EOI.
 */

import { LoopGuard, MalformedError, ensureBounds, u16be, viewOf } from "../bytes.js";
import type { InspectorResult, ResolvedPolicy, VerdictMeta } from "../types.js";
import { checkDimensions, finishWithTrailing } from "./image.js";

export const JPEG_MAX_MARKERS = 4096;

/**
 * Start-Of-Frame markers. SPEC requires C0/C1/C2; all other SOFn variants
 * (lossless, hierarchical, arithmetic) are also parsed so their dimensions are
 * enforced too, instead of slipping past the pixel-flood check.
 */
function isSof(marker: number): boolean {
  return marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc;
}

function isStandalone(marker: number): boolean {
  return (marker >= 0xd0 && marker <= 0xd7) || marker === 0x01;
}

/**
 * Skip entropy-coded scan data starting at `start`. Returns the offset of the
 * next real marker's 0xFF byte. Linear; every step advances.
 */
function skipEntropyData(bytes: Uint8Array, start: number): number {
  const size = bytes.length;
  let i = start;
  while (i < size) {
    if (bytes[i] !== 0xff) {
      i++;
      continue;
    }
    const next = bytes[i + 1];
    if (next === undefined) break;
    if (next === 0x00 || (next >= 0xd0 && next <= 0xd7)) {
      i += 2; // byte stuffing or restart marker
    } else if (next === 0xff) {
      i += 1; // fill byte
    } else {
      return i;
    }
  }
  throw new MalformedError("JPEG scan data is truncated (no EOI)");
}

export function inspectJpeg(bytes: Uint8Array, policy: ResolvedPolicy): InspectorResult {
  const view = viewOf(bytes);
  const size = bytes.byteLength;

  if (size < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) {
    throw new MalformedError("Invalid JPEG SOI marker");
  }

  const rejectTrailing = policy.image.rejectTrailingData;
  const loop = new LoopGuard(JPEG_MAX_MARKERS, "JPEG marker");
  let meta: VerdictMeta | undefined;
  let offset = 2;

  while (offset < size) {
    if (bytes[offset] !== 0xff) throw new MalformedError("Expected JPEG marker", { offset });

    // Skip fill bytes (any number of 0xFF before the marker code).
    let p = offset;
    while (p < size && bytes[p] === 0xff) p++;
    if (p >= size) throw new MalformedError("Truncated JPEG marker", { offset });
    const marker = bytes[p] as number;
    p++;

    if (marker === 0x00) throw new MalformedError("Unexpected stuffed byte outside scan", { offset });
    if (marker === 0xd8) throw new MalformedError("Unexpected second SOI marker", { offset });

    if (marker === 0xd9) {
      loop.step(offset, p);
      if (meta === undefined) throw new MalformedError("JPEG reached EOI without a SOF frame header");
      return finishWithTrailing(meta, p, size, policy, "JPEG EOI");
    }

    if (isStandalone(marker)) {
      loop.step(offset, p);
      offset = p;
      continue;
    }

    // Segment with a 16-bit big-endian length that includes itself.
    const length = u16be(view, p);
    if (length < 2) throw new MalformedError("Invalid JPEG segment length", { offset, length });
    ensureBounds(size, p, length, "JPEG segment");
    let next = p + length;

    if (isSof(marker)) {
      if (meta !== undefined) throw new MalformedError("Multiple JPEG SOF markers", { offset });
      if (length < 8) throw new MalformedError("JPEG SOF segment too short", { offset, length });
      const height = u16be(view, p + 3);
      const width = u16be(view, p + 5);
      const dims = checkDimensions(width, height, policy, "JPEG");
      if (!dims.ok) return dims;
      meta = dims.meta;
      // SPEC: without trailing-data checks, stop once a valid SOF is verified.
      if (!rejectTrailing) return { ok: true, meta };
    } else if (marker === 0xda) {
      if (meta === undefined) throw new MalformedError("JPEG SOS before SOF", { offset });
      next = skipEntropyData(bytes, next);
    }

    loop.step(offset, next);
    offset = next;
  }

  throw new MalformedError(meta === undefined ? "JPEG has no SOF frame header" : "JPEG is missing EOI");
}
