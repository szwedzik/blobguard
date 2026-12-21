/**
 * GIF inspector: header, logical screen dimensions, and a bounded block walk
 * to the trailer (validates frame dimensions and detects trailing data).
 */

import { LoopGuard, MalformedError, ensureBounds, matchAscii, u16le, u8, viewOf } from "../bytes.js";
import type { InspectorResult, ResolvedPolicy } from "../types.js";
import { checkDimensions, finishWithTrailing } from "./image.js";

export const GIF_MAX_BLOCKS = 65536;
/** Logical Screen Descriptor ends at offset 13 (header 6 + LSD 7). */
const HEADER_SIZE = 13;

/** Skip a chain of data sub-blocks; returns the offset after the 0 terminator. */
function skipSubBlocks(bytes: Uint8Array, view: DataView, start: number): number {
  // Every sub-block consumes >= 1 byte, so the byte length is a hard cap.
  const loop = new LoopGuard(bytes.length, "GIF sub-block");
  let offset = start;
  for (;;) {
    const len = u8(view, offset);
    if (len === 0) return offset + 1;
    const next = offset + 1 + len;
    ensureBounds(bytes.length, offset + 1, len, "GIF sub-block");
    loop.step(offset, next);
    offset = next;
  }
}

function colorTableSize(packed: number): number {
  return packed & 0x80 ? 3 * (1 << ((packed & 0x07) + 1)) : 0;
}

export function inspectGif(bytes: Uint8Array, policy: ResolvedPolicy): InspectorResult {
  const view = viewOf(bytes);
  const size = bytes.byteLength;

  if (!matchAscii(bytes, 0, "GIF87a") && !matchAscii(bytes, 0, "GIF89a")) {
    throw new MalformedError("Invalid GIF signature");
  }
  if (size < HEADER_SIZE) throw new MalformedError("GIF header is truncated", { size });

  const width = u16le(view, 6);
  const height = u16le(view, 8);
  const dims = checkDimensions(width, height, policy, "GIF");
  if (!dims.ok) return dims;

  let offset = HEADER_SIZE + colorTableSize(u8(view, 10));
  ensureBounds(size, 0, offset, "GIF global color table");

  const loop = new LoopGuard(GIF_MAX_BLOCKS, "GIF block");
  let frames = 0;
  for (;;) {
    const introducer = u8(view, offset);
    let next: number;

    if (introducer === 0x3b) {
      // Trailer
      loop.step(offset, offset + 1);
      if (frames === 0) throw new MalformedError("GIF has no image data");
      return finishWithTrailing(dims.meta, offset + 1, size, policy, "GIF trailer");
    } else if (introducer === 0x21) {
      // Extension: introducer, label, sub-blocks
      ensureBounds(size, offset, 2, "GIF extension");
      next = skipSubBlocks(bytes, view, offset + 2);
    } else if (introducer === 0x2c) {
      // Image descriptor (10 bytes) + optional local color table + LZW min code size + sub-blocks
      ensureBounds(size, offset, 10, "GIF image descriptor");
      const frameW = u16le(view, offset + 5);
      const frameH = u16le(view, offset + 7);
      const frame = checkDimensions(frameW, frameH, policy, "GIF frame");
      if (!frame.ok) return frame;
      const afterTable = offset + 10 + colorTableSize(u8(view, offset + 9));
      ensureBounds(size, afterTable, 1, "GIF image data");
      next = skipSubBlocks(bytes, view, afterTable + 1);
      frames++;
    } else {
      throw new MalformedError("Unknown GIF block", { offset, introducer });
    }

    loop.step(offset, next);
    offset = next;
  }
}
