/**
 * PNG inspector: signature, IHDR, dimension caps, bounded chunk walk to IEND.
 */

import { LoopGuard, MalformedError, ensureBounds, matchAscii, matchBytes, u32be, viewOf } from "../bytes.js";
import type { InspectorResult, ResolvedPolicy } from "../types.js";
import { checkDimensions, finishWithTrailing } from "./image.js";

const SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] as const;
export const PNG_MAX_CHUNKS = 2048;
const MAX_CHUNK_LENGTH = 0x7fffffff; // PNG spec: lengths are limited to 2^31 - 1
const CHUNK_OVERHEAD = 12; // length(4) + type(4) + crc(4)

function isChunkTypeByte(b: number): boolean {
  return (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a);
}

export function inspectPng(bytes: Uint8Array, policy: ResolvedPolicy): InspectorResult {
  const view = viewOf(bytes);
  const size = bytes.byteLength;

  if (!matchBytes(bytes, 0, SIGNATURE)) throw new MalformedError("Invalid PNG signature");
  ensureBounds(size, 8, 8 + 13 + 4, "PNG IHDR chunk");
  if (u32be(view, 8) !== 13 || !matchAscii(bytes, 12, "IHDR")) {
    throw new MalformedError("First PNG chunk must be IHDR with length 13");
  }

  const width = u32be(view, 16);
  const height = u32be(view, 20);
  if (width > MAX_CHUNK_LENGTH || height > MAX_CHUNK_LENGTH) {
    throw new MalformedError("PNG dimensions exceed 2^31 - 1", { width, height });
  }
  const dims = checkDimensions(width, height, policy, "PNG");
  if (!dims.ok) return dims;

  // Bounded chunk walk.
  const loop = new LoopGuard(PNG_MAX_CHUNKS, "PNG chunk");
  let offset = 8;
  let sawIdat = false;
  let iendEnd = -1;

  while (offset < size) {
    ensureBounds(size, offset, 8, "PNG chunk header");
    const length = u32be(view, offset);
    if (length > MAX_CHUNK_LENGTH) throw new MalformedError("PNG chunk length overflow", { offset, length });
    for (let i = 4; i < 8; i++) {
      if (!isChunkTypeByte(bytes[offset + i] as number)) {
        throw new MalformedError("Invalid PNG chunk type", { offset });
      }
    }
    ensureBounds(size, offset, CHUNK_OVERHEAD + length, "PNG chunk");
    const next = offset + CHUNK_OVERHEAD + length;

    if (offset !== 8 && matchAscii(bytes, offset + 4, "IHDR")) {
      throw new MalformedError("Duplicate PNG IHDR chunk", { offset });
    }
    if (matchAscii(bytes, offset + 4, "IDAT")) sawIdat = true;

    loop.step(offset, next);

    if (matchAscii(bytes, offset + 4, "IEND")) {
      if (length !== 0) throw new MalformedError("PNG IEND chunk must be empty", { offset });
      iendEnd = next;
      break;
    }
    offset = next;
  }

  if (iendEnd < 0) throw new MalformedError("PNG is missing IEND chunk");
  if (!sawIdat) throw new MalformedError("PNG has no IDAT chunk");

  return finishWithTrailing(dims.meta, iendEnd, size, policy, "PNG IEND");
}
