/**
 * PNG inspector: signature, IHDR, dimension caps, bounded chunk walk to IEND.
 */

import {
  LoopGuard,
  MalformedError,
  createSafeDataView,
  ensureBounds,
  matchAscii,
  matchBytes,
  readUint32BE,
} from "../bytes.js";
import type { InspectorResult, ResolvedPolicy } from "../types.js";
import { checkCumulativePixels, checkDimensions, finishWithTrailing } from "./image.js";

/** Standard 8-byte PNG signature (`\x89PNG\r\n\x1a\n`). */
const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] as const;

/** Hard cap on chunks walked per PNG file. */
export const PNG_MAX_CHUNKS = 2048;

/** Per the PNG specification, chunk lengths and dimensions are bounded by `2^31 - 1`. */
const MAX_CHUNK_LENGTH = 0x7fffffff;

/** Length of the fixed PNG file signature in bytes. */
const PNG_SIGNATURE_LENGTH = 8;
/** Fixed payload length of an `IHDR` chunk in bytes. */
const PNG_IHDR_DATA_LENGTH = 13;
/** Byte length of a chunk header (`length` 4 + `type` 4). */
const PNG_CHUNK_HEADER_SIZE = 8;
/** Byte length of a chunk trailing CRC-32 checksum. */
const PNG_CRC_LENGTH = 4;
/** Total framing overhead per PNG chunk (`length` 4 + `type` 4 + `crc` 4). */
const PNG_CHUNK_OVERHEAD = PNG_CHUNK_HEADER_SIZE + PNG_CRC_LENGTH;
/** Total byte size of a valid `IHDR` chunk (`length` 4 + `type` 4 + `data` 13 + `crc` 4). */
const PNG_IHDR_CHUNK_TOTAL_SIZE = PNG_CHUNK_HEADER_SIZE + PNG_IHDR_DATA_LENGTH + PNG_CRC_LENGTH;
/** Offset of the `IHDR` chunk type field relative to byte 0 of the file. */
const PNG_IHDR_TYPE_OFFSET = 12;
/** Offset of the 32-bit big-endian width field inside `IHDR`. */
const PNG_IHDR_WIDTH_OFFSET = 16;
/** Offset of the 32-bit big-endian height field inside `IHDR`. */
const PNG_IHDR_HEIGHT_OFFSET = 20;
/** Start offset of the 4-byte chunk type relative to the start of a chunk. */
const PNG_CHUNK_TYPE_START = 4;
/** Exclusive end offset of the 4-byte chunk type relative to the start of a chunk. */
const PNG_CHUNK_TYPE_END = 8;
/** Fixed payload length of an APNG `fcTL` (frame control) chunk in bytes. */
const APNG_FCTL_DATA_LENGTH = 26;
/** Offsets of the 32-bit frame width / height fields inside `fcTL` data (after `sequence_number`). */
const APNG_FCTL_WIDTH_OFFSET = 4;
const APNG_FCTL_HEIGHT_OFFSET = 8;

/** ASCII character code bounds used to validate PNG chunk type letters. */
const ASCII_UPPER_A = 0x41;
const ASCII_UPPER_Z = 0x5a;
const ASCII_LOWER_A = 0x61;
const ASCII_LOWER_Z = 0x7a;

/**
 * Check whether `byte` is a valid ASCII letter allowed inside a 4-byte PNG chunk type.
 *
 * @param byte - Byte value from the chunk type field.
 * @returns `true` if `byte` is `'A'`–`'Z'` or `'a'`–`'z'`, otherwise `false`.
 */
function isChunkTypeByte(byte: number): boolean {
  return (
    (byte >= ASCII_UPPER_A && byte <= ASCII_UPPER_Z) ||
    (byte >= ASCII_LOWER_A && byte <= ASCII_LOWER_Z)
  );
}

/**
 * Validate an APNG `fcTL` frame-control chunk's length and pixel dimensions.
 *
 * @param view - Bounds-scoped `DataView` over the PNG buffer.
 * @param offset - Chunk start offset (for error details).
 * @param chunkDataLength - Declared payload length of the `fcTL` chunk.
 * @param policy - Resolved guard policy enforcing frame dimension caps.
 * @returns Frame pixel count or a dimension/pixel-flood rejection.
 * @throws {MalformedError} If the chunk length is not 26 bytes or dimensions exceed `2^31 - 1`.
 */
function inspectApngFctlChunk(
  view: DataView,
  offset: number,
  chunkDataLength: number,
  policy: ResolvedPolicy,
): { framePixels: number; rejection?: Extract<InspectorResult, { ok: false }> } {
  if (chunkDataLength !== APNG_FCTL_DATA_LENGTH) {
    throw new MalformedError("APNG fcTL chunk must be 26 bytes", {
      offset,
      length: chunkDataLength,
    });
  }
  const chunkDataOffset = offset + PNG_CHUNK_HEADER_SIZE;
  const frameWidth = readUint32BE(view, chunkDataOffset + APNG_FCTL_WIDTH_OFFSET);
  const frameHeight = readUint32BE(view, chunkDataOffset + APNG_FCTL_HEIGHT_OFFSET);
  if (frameWidth > MAX_CHUNK_LENGTH || frameHeight > MAX_CHUNK_LENGTH) {
    throw new MalformedError("APNG frame dimensions exceed 2^31 - 1", { frameWidth, frameHeight });
  }
  const frameCheck = checkDimensions(frameWidth, frameHeight, policy, "APNG frame");
  if (!frameCheck.ok) return { framePixels: 0, rejection: frameCheck };
  return { framePixels: frameWidth * frameHeight };
}

/**
 * Validate a PNG file's signature, `IHDR` header, dimensions, APNG `fcTL` frame sizes
 * (per-frame and cumulative), and bounded chunk stream through `IEND`.
 *
 * @param bytes - Untrusted PNG file bytes.
 * @param policy - Resolved guard policy enforcing dimension and trailing-data limits.
 * @returns An accepted result containing image metadata or a structured rejection result.
 * @throws {MalformedError} If the signature, `IHDR`, chunk headers, `IDAT` presence, or `IEND` are invalid.
 */
export function inspectPng(bytes: Uint8Array, policy: ResolvedPolicy): InspectorResult {
  const view = createSafeDataView(bytes);
  const size = bytes.byteLength;

  if (!matchBytes(bytes, 0, PNG_SIGNATURE)) throw new MalformedError("Invalid PNG signature");
  ensureBounds(size, PNG_SIGNATURE_LENGTH, PNG_IHDR_CHUNK_TOTAL_SIZE, "PNG IHDR chunk");
  if (
    readUint32BE(view, PNG_SIGNATURE_LENGTH) !== PNG_IHDR_DATA_LENGTH ||
    !matchAscii(bytes, PNG_IHDR_TYPE_OFFSET, "IHDR")
  ) {
    throw new MalformedError("First PNG chunk must be IHDR with length 13");
  }

  const width = readUint32BE(view, PNG_IHDR_WIDTH_OFFSET);
  const height = readUint32BE(view, PNG_IHDR_HEIGHT_OFFSET);
  if (width > MAX_CHUNK_LENGTH || height > MAX_CHUNK_LENGTH) {
    throw new MalformedError("PNG dimensions exceed 2^31 - 1", { width, height });
  }
  const dimensionCheck = checkDimensions(width, height, policy, "PNG");
  if (!dimensionCheck.ok) return dimensionCheck;

  const loop = new LoopGuard(PNG_MAX_CHUNKS, "PNG chunk");
  let offset = PNG_SIGNATURE_LENGTH;
  let sawIdat = false;
  let iendEndOffset = -1;
  let totalFramePixels = 0;

  while (offset < size) {
    ensureBounds(size, offset, PNG_CHUNK_HEADER_SIZE, "PNG chunk header");
    const chunkDataLength = readUint32BE(view, offset);
    if (chunkDataLength > MAX_CHUNK_LENGTH) {
      throw new MalformedError("PNG chunk length overflow", { offset, length: chunkDataLength });
    }
    for (let i = PNG_CHUNK_TYPE_START; i < PNG_CHUNK_TYPE_END; i++) {
      if (!isChunkTypeByte(bytes[offset + i] as number)) {
        throw new MalformedError("Invalid PNG chunk type", { offset });
      }
    }
    ensureBounds(size, offset, PNG_CHUNK_OVERHEAD + chunkDataLength, "PNG chunk");
    const nextChunkOffset = offset + PNG_CHUNK_OVERHEAD + chunkDataLength;

    if (
      offset !== PNG_SIGNATURE_LENGTH &&
      matchAscii(bytes, offset + PNG_CHUNK_TYPE_START, "IHDR")
    ) {
      throw new MalformedError("Duplicate PNG IHDR chunk", { offset });
    }
    if (matchAscii(bytes, offset + PNG_CHUNK_TYPE_START, "IDAT")) sawIdat = true;
    if (matchAscii(bytes, offset + PNG_CHUNK_TYPE_START, "fcTL")) {
      const fctl = inspectApngFctlChunk(view, offset, chunkDataLength, policy);
      if (fctl.rejection !== undefined) return fctl.rejection;
      totalFramePixels += fctl.framePixels;
      const cumulativeRejection = checkCumulativePixels(totalFramePixels, policy, "APNG");
      if (cumulativeRejection !== undefined) return cumulativeRejection;
    }

    loop.step(offset, nextChunkOffset);
    if (matchAscii(bytes, offset + PNG_CHUNK_TYPE_START, "IEND")) {
      if (chunkDataLength !== 0)
        throw new MalformedError("PNG IEND chunk must be empty", { offset });
      iendEndOffset = nextChunkOffset;
      break;
    }
    offset = nextChunkOffset;
  }

  if (iendEndOffset < 0) throw new MalformedError("PNG is missing IEND chunk");
  if (!sawIdat) throw new MalformedError("PNG has no IDAT chunk");
  return finishWithTrailing(dimensionCheck.meta, iendEndOffset, size, policy, "PNG IEND");
}
