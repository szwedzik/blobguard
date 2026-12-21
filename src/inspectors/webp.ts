/**
 * WebP inspector: RIFF container validation, VP8 / VP8L / VP8X dimension
 * extraction, bounded chunk walk, and per-frame dimension enforcement.
 */

import {
  LoopGuard,
  MalformedError,
  ensureBounds,
  matchAscii,
  matchBytes,
  readAscii,
  u16le,
  u24le,
  u32le,
  u8,
  viewOf,
} from "../bytes.js";
import type { InspectorResult, ResolvedPolicy, VerdictMeta } from "../types.js";
import { checkDimensions, finishWithTrailing, type DimensionCheck } from "./image.js";

export const WEBP_MAX_CHUNKS = 2048;
const VP8_START_CODE = [0x9d, 0x01, 0x2a] as const;

interface Dims {
  width: number;
  height: number;
}

/** `VP8 ` (lossy) bitstream header; `data` is the chunk payload offset. */
function readVp8(bytes: Uint8Array, view: DataView, data: number, chunkSize: number): Dims {
  if (chunkSize < 10) throw new MalformedError("VP8 chunk too small", { chunkSize });
  const frameTag = u24le(view, data);
  if ((frameTag & 0x1) !== 0) throw new MalformedError("VP8 bitstream is not a keyframe");
  if (!matchBytes(bytes, data + 3, VP8_START_CODE)) throw new MalformedError("Invalid VP8 start code");
  return { width: u16le(view, data + 6) & 0x3fff, height: u16le(view, data + 8) & 0x3fff };
}

/** `VP8L` (lossless) bitstream header. */
function readVp8l(view: DataView, data: number, chunkSize: number): Dims {
  if (chunkSize < 5) throw new MalformedError("VP8L chunk too small", { chunkSize });
  if (u8(view, data) !== 0x2f) throw new MalformedError("Invalid VP8L signature");
  const bits = u32le(view, data + 1);
  if (bits >>> 29 !== 0) throw new MalformedError("Unsupported VP8L version");
  return { width: (bits & 0x3fff) + 1, height: ((bits >>> 14) & 0x3fff) + 1 };
}

/** `VP8X` (extended) canvas header. */
function readVp8x(view: DataView, data: number, chunkSize: number): Dims {
  if (chunkSize < 10) throw new MalformedError("VP8X chunk too small", { chunkSize });
  return { width: u24le(view, data + 4) + 1, height: u24le(view, data + 7) + 1 };
}

export function inspectWebp(bytes: Uint8Array, policy: ResolvedPolicy): InspectorResult {
  const view = viewOf(bytes);
  const size = bytes.byteLength;

  if (!matchAscii(bytes, 0, "RIFF") || !matchAscii(bytes, 8, "WEBP")) {
    throw new MalformedError("Invalid WebP RIFF header");
  }
  ensureBounds(size, 0, 20, "WebP header");
  const riffSize = u32le(view, 4);
  if (riffSize < 4 + 8) throw new MalformedError("WebP RIFF size too small", { riffSize });
  const riffEnd = 8 + riffSize;
  if (riffEnd > size) throw new MalformedError("WebP is truncated", { riffSize, size });

  // First chunk at offset 12 defines the format.
  const firstType = readAscii(bytes, 12, 4);
  const firstSize = u32le(view, 16);
  ensureBounds(riffEnd, 20, firstSize, "WebP first chunk");

  let canvas: Dims;
  if (firstType === "VP8 ") canvas = readVp8(bytes, view, 20, firstSize);
  else if (firstType === "VP8L") canvas = readVp8l(view, 20, firstSize);
  else if (firstType === "VP8X") canvas = readVp8x(view, 20, firstSize);
  else throw new MalformedError("Unknown WebP chunk at offset 12", { chunk: firstType });

  const dims = checkDimensions(canvas.width, canvas.height, policy, "WebP");
  if (!dims.ok) return dims;
  const meta: VerdictMeta = dims.meta;

  // Bounded walk over every top-level chunk; validates structure and checks
  // nested bitstream / animation frame dimensions against the same policy.
  const loop = new LoopGuard(WEBP_MAX_CHUNKS, "WebP chunk");
  let offset = 12;
  while (offset < riffEnd) {
    ensureBounds(riffEnd, offset, 8, "WebP chunk header");
    const type = readAscii(bytes, offset, 4);
    const chunkSize = u32le(view, offset + 4);
    const data = offset + 8;
    ensureBounds(riffEnd, data, chunkSize, "WebP chunk");
    // Odd-sized chunks are padded; tolerate a missing final pad byte at EOF.
    const next = Math.min(data + chunkSize + (chunkSize & 1), riffEnd);

    if (offset !== 12) {
      let inner: DimensionCheck | undefined;
      if (type === "VP8 ") {
        const d = readVp8(bytes, view, data, chunkSize);
        inner = checkDimensions(d.width, d.height, policy, "WebP frame");
      } else if (type === "VP8L") {
        const d = readVp8l(view, data, chunkSize);
        inner = checkDimensions(d.width, d.height, policy, "WebP frame");
      } else if (type === "ANMF") {
        if (chunkSize < 16) throw new MalformedError("WebP ANMF chunk too small");
        inner = checkDimensions(u24le(view, data + 6) + 1, u24le(view, data + 9) + 1, policy, "WebP frame");
      } else if (type === "VP8X") {
        throw new MalformedError("Duplicate WebP VP8X chunk", { offset });
      }
      if (inner !== undefined && !inner.ok) return inner;
    }

    loop.step(offset, next);
    offset = next;
  }

  return finishWithTrailing(meta, riffEnd, size, policy, "WebP RIFF container");
}
