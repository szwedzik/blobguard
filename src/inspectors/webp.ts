/**
 * WebP inspector: RIFF container validation, VP8 / VP8L / VP8X dimension
 * extraction, bounded chunk walk, and per-frame dimension enforcement.
 */

import {
  LoopGuard,
  MalformedError,
  createSafeDataView,
  ensureBounds,
  matchAscii,
  matchBytes,
  readAscii,
  readUint16LE,
  readUint24LE,
  readUint32LE,
  readUint8,
} from "../bytes.js";
import type { InspectorResult, ResolvedPolicy, VerdictMeta } from "../types.js";
import {
  checkCumulativePixels,
  checkDimensions,
  finishWithTrailing,
  type DimensionCheck,
} from "./image.js";

/** Hard cap on top-level RIFF chunks walked per WebP file. */
export const WEBP_MAX_CHUNKS = 2048;

/** 3-byte VP8 keyframe start code (`0x9D 0x01 0x2A`). */
const VP8_START_CODE = [0x9d, 0x01, 0x2a] as const;

/** RIFF container header sizes and field offsets. */
const WEBP_HEADER_MIN_SIZE = 20;
const RIFF_SIZE_OFFSET = 4;
const RIFF_HEADER_SIZE = 8;
const WEBP_FOURCC_OFFSET = 8;
const WEBP_FIRST_CHUNK_OFFSET = 12;
const WEBP_FIRST_CHUNK_SIZE_OFFSET = 16;
const WEBP_FIRST_CHUNK_DATA_OFFSET = 20;
const WEBP_CHUNK_HEADER_SIZE = 8;
const FOURCC_LENGTH = 4;
const WEBP_MIN_RIFF_SIZE = FOURCC_LENGTH + WEBP_CHUNK_HEADER_SIZE;
/** Bit mask enforcing even-byte padding on odd-sized RIFF chunks. */
const ODD_LENGTH_ALIGNMENT_MASK = 1;

/** Lossy `VP8 ` chunk header constants. */
const VP8_MIN_CHUNK_SIZE = 10;
const VP8_KEYFRAME_MASK = 0x01;
const VP8_START_CODE_OFFSET = 3;
const VP8_WIDTH_OFFSET = 6;
const VP8_HEIGHT_OFFSET = 8;
/** 14-bit dimension mask clearing the 2-bit horizontal/vertical scale fields. */
const VP8_DIMENSION_MASK = 0x3fff;

/** Lossless `VP8L` chunk header constants. */
const VP8L_MIN_CHUNK_SIZE = 5;
const VP8L_SIGNATURE_BYTE = 0x2f;
const VP8L_BITS_OFFSET = 1;
const VP8L_VERSION_SHIFT = 29;
const VP8L_HEIGHT_SHIFT = 14;
const VP8L_DIMENSION_MASK = 0x3fff;
const VP8L_DIMENSION_OFFSET = 1;

/** Extended `VP8X` canvas header constants. */
const VP8X_MIN_CHUNK_SIZE = 10;
const VP8X_WIDTH_OFFSET = 4;
const VP8X_HEIGHT_OFFSET = 7;
const VP8X_DIMENSION_OFFSET = 1;

/** Animated `ANMF` frame header constants; frame sub-chunks start after the 16-byte header. */
const ANMF_HEADER_SIZE = 16;
const ANMF_WIDTH_OFFSET = 6;
const ANMF_HEIGHT_OFFSET = 9;
const ANMF_DIMENSION_OFFSET = 1;

interface ImageDimensions {
  width: number;
  height: number;
}

/**
 * Compute where the next RIFF chunk starts: odd-sized chunks carry one pad byte,
 * and a missing final pad byte at the end of the enclosing container is tolerated.
 *
 * @param payloadOffset - Offset of the chunk payload.
 * @param chunkSize - Declared payload size.
 * @param containerEnd - Exclusive end of the enclosing container.
 * @returns Offset of the next chunk header.
 */
function nextRiffChunkOffset(
  payloadOffset: number,
  chunkSize: number,
  containerEnd: number,
): number {
  return Math.min(
    payloadOffset + chunkSize + (chunkSize & ODD_LENGTH_ALIGNMENT_MASK),
    containerEnd,
  );
}

/**
 * Walk the sub-chunks of an `ANMF` frame (`ALPH`, `VP8 `, `VP8L`, unknown), validating
 * every bitstream's dimensions and requiring it to fit inside the declared frame.
 *
 * @param bytes - Complete WebP byte buffer.
 * @param view - Bounds-scoped `DataView` over `bytes`.
 * @param payloadOffset - Offset of the `ANMF` chunk payload.
 * @param chunkSize - Declared `ANMF` payload size.
 * @param frame - Frame dimensions declared in the `ANMF` header.
 * @param policy - Resolved guard policy.
 * @returns A dimension rejection for an oversized bitstream, otherwise `undefined`.
 * @throws {MalformedError} If sub-chunks are truncated, a bitstream is invalid or larger than the frame, or the frame has no bitstream.
 */
function checkAnimationFrame(
  bytes: Uint8Array,
  view: DataView,
  payloadOffset: number,
  chunkSize: number,
  frame: ImageDimensions,
  policy: ResolvedPolicy,
): DimensionCheck | undefined {
  const frameEnd = payloadOffset + chunkSize;
  const loop = new LoopGuard(WEBP_MAX_CHUNKS, "WebP ANMF sub-chunk");
  let sawBitstream = false;
  let offset = payloadOffset + ANMF_HEADER_SIZE;
  while (offset < frameEnd) {
    ensureBounds(frameEnd, offset, WEBP_CHUNK_HEADER_SIZE, "WebP ANMF sub-chunk header");
    const subChunkType = readAscii(bytes, offset, FOURCC_LENGTH);
    const subChunkSize = readUint32LE(view, offset + FOURCC_LENGTH);
    const subPayloadOffset = offset + WEBP_CHUNK_HEADER_SIZE;
    ensureBounds(frameEnd, subPayloadOffset, subChunkSize, "WebP ANMF sub-chunk");

    let bitstream: ImageDimensions | undefined;
    if (subChunkType === "VP8 ") {
      bitstream = readVp8Dimensions(bytes, view, subPayloadOffset, subChunkSize);
    } else if (subChunkType === "VP8L") {
      bitstream = readVp8lDimensions(view, subPayloadOffset, subChunkSize);
    }
    if (bitstream !== undefined) {
      const bitstreamCheck = checkDimensions(
        bitstream.width,
        bitstream.height,
        policy,
        "WebP frame",
      );
      if (!bitstreamCheck.ok) return bitstreamCheck;
      if (bitstream.width > frame.width || bitstream.height > frame.height) {
        throw new MalformedError("WebP ANMF bitstream is larger than its frame", {
          frame,
          bitstream,
        });
      }
      sawBitstream = true;
    }

    const nextOffset = nextRiffChunkOffset(subPayloadOffset, subChunkSize, frameEnd);
    loop.step(offset, nextOffset);
    offset = nextOffset;
  }
  if (!sawBitstream) throw new MalformedError("WebP ANMF frame has no VP8/VP8L bitstream");
  return undefined;
}

/**
 * Parse width and height from a lossy `VP8 ` bitstream chunk header.
 *
 * @param bytes - Complete WebP byte buffer.
 * @param view - Bounds-scoped `DataView` over `bytes`.
 * @param payloadOffset - Byte offset where the `VP8 ` chunk payload begins.
 * @param chunkSize - Declared payload length of the `VP8 ` chunk in bytes.
 * @returns The decoded `{ width, height }` in pixels.
 * @throws {MalformedError} If the chunk is too small, not a keyframe, or lacks the VP8 start code.
 */
function readVp8Dimensions(
  bytes: Uint8Array,
  view: DataView,
  payloadOffset: number,
  chunkSize: number,
): ImageDimensions {
  if (chunkSize < VP8_MIN_CHUNK_SIZE) {
    throw new MalformedError("VP8 chunk too small", { chunkSize });
  }
  const frameTag = readUint24LE(view, payloadOffset);
  if ((frameTag & VP8_KEYFRAME_MASK) !== 0) {
    throw new MalformedError("VP8 bitstream is not a keyframe");
  }
  if (!matchBytes(bytes, payloadOffset + VP8_START_CODE_OFFSET, VP8_START_CODE)) {
    throw new MalformedError("Invalid VP8 start code");
  }
  return {
    width: readUint16LE(view, payloadOffset + VP8_WIDTH_OFFSET) & VP8_DIMENSION_MASK,
    height: readUint16LE(view, payloadOffset + VP8_HEIGHT_OFFSET) & VP8_DIMENSION_MASK,
  };
}

/**
 * Parse width and height from a lossless `VP8L` bitstream chunk header.
 *
 * @param view - Bounds-scoped `DataView` over the WebP buffer.
 * @param payloadOffset - Byte offset where the `VP8L` chunk payload begins.
 * @param chunkSize - Declared payload length of the `VP8L` chunk in bytes.
 * @returns The decoded `{ width, height }` in pixels.
 * @throws {MalformedError} If the chunk is too small, has an invalid signature byte, or an unsupported version.
 */
function readVp8lDimensions(
  view: DataView,
  payloadOffset: number,
  chunkSize: number,
): ImageDimensions {
  if (chunkSize < VP8L_MIN_CHUNK_SIZE) {
    throw new MalformedError("VP8L chunk too small", { chunkSize });
  }
  if (readUint8(view, payloadOffset) !== VP8L_SIGNATURE_BYTE) {
    throw new MalformedError("Invalid VP8L signature");
  }
  const headerBits = readUint32LE(view, payloadOffset + VP8L_BITS_OFFSET);
  if (headerBits >>> VP8L_VERSION_SHIFT !== 0) {
    throw new MalformedError("Unsupported VP8L version");
  }
  return {
    width: (headerBits & VP8L_DIMENSION_MASK) + VP8L_DIMENSION_OFFSET,
    height: ((headerBits >>> VP8L_HEIGHT_SHIFT) & VP8L_DIMENSION_MASK) + VP8L_DIMENSION_OFFSET,
  };
}

/**
 * Parse canvas width and height from an extended `VP8X` chunk header.
 *
 * @param view - Bounds-scoped `DataView` over the WebP buffer.
 * @param payloadOffset - Byte offset where the `VP8X` chunk payload begins.
 * @param chunkSize - Declared payload length of the `VP8X` chunk in bytes.
 * @returns The decoded canvas `{ width, height }` in pixels.
 * @throws {MalformedError} If the `VP8X` chunk is smaller than 10 bytes.
 */
function readVp8xDimensions(
  view: DataView,
  payloadOffset: number,
  chunkSize: number,
): ImageDimensions {
  if (chunkSize < VP8X_MIN_CHUNK_SIZE) {
    throw new MalformedError("VP8X chunk too small", { chunkSize });
  }
  return {
    width: readUint24LE(view, payloadOffset + VP8X_WIDTH_OFFSET) + VP8X_DIMENSION_OFFSET,
    height: readUint24LE(view, payloadOffset + VP8X_HEIGHT_OFFSET) + VP8X_DIMENSION_OFFSET,
  };
}

/**
 * Validate a non-initial top-level WebP chunk (`VP8 `, `VP8L`, `ANMF`, or duplicate `VP8X`).
 *
 * @param bytes - Complete WebP byte buffer.
 * @param view - Bounds-scoped `DataView` over `bytes`.
 * @param offset - Chunk start offset (used in duplicate-`VP8X` diagnostics).
 * @param chunkType - 4-character RIFF FourCC chunk type.
 * @param payloadOffset - Byte offset where the chunk payload begins.
 * @param chunkSize - Declared chunk payload size in bytes.
 * @param policy - Resolved guard policy.
 * @returns Frame pixel count (0 for non-image chunks) and optional dimension rejection.
 * @throws {MalformedError} If the chunk is malformed, oversized, or a duplicate `VP8X`.
 */
function inspectWebpFrameChunk(
  bytes: Uint8Array,
  view: DataView,
  offset: number,
  chunkType: string,
  payloadOffset: number,
  chunkSize: number,
  policy: ResolvedPolicy,
): { framePixels: number; rejection?: DimensionCheck } {
  let frame: ImageDimensions | undefined;
  if (chunkType === "VP8 ") {
    frame = readVp8Dimensions(bytes, view, payloadOffset, chunkSize);
  } else if (chunkType === "VP8L") {
    frame = readVp8lDimensions(view, payloadOffset, chunkSize);
  } else if (chunkType === "ANMF") {
    if (chunkSize < ANMF_HEADER_SIZE) throw new MalformedError("WebP ANMF chunk too small");
    frame = {
      width: readUint24LE(view, payloadOffset + ANMF_WIDTH_OFFSET) + ANMF_DIMENSION_OFFSET,
      height: readUint24LE(view, payloadOffset + ANMF_HEIGHT_OFFSET) + ANMF_DIMENSION_OFFSET,
    };
  } else if (chunkType === "VP8X") {
    throw new MalformedError("Duplicate WebP VP8X chunk", { offset });
  }
  if (frame === undefined) return { framePixels: 0 };

  const frameCheck = checkDimensions(frame.width, frame.height, policy, "WebP frame");
  if (!frameCheck.ok) return { framePixels: 0, rejection: frameCheck };
  if (chunkType === "ANMF") {
    const nestedRejection = checkAnimationFrame(
      bytes,
      view,
      payloadOffset,
      chunkSize,
      frame,
      policy,
    );
    if (nestedRejection !== undefined) return { framePixels: 0, rejection: nestedRejection };
  }
  return { framePixels: frame.width * frame.height };
}

/**
 * Validate a WebP file's RIFF container, primary canvas header, every top-level chunk,
 * every `ANMF` frame's nested bitstreams, and cumulative animation pixels.
 *
 * @param bytes - Untrusted WebP file bytes.
 * @param policy - Resolved guard policy enforcing dimension and trailing-data limits.
 * @returns An accepted result containing image metadata or a structured rejection result.
 * @throws {MalformedError} If the RIFF header, chunk framing, or bitstream headers are invalid,
 *   or a `VP8X` container carries no image chunk.
 */
export function inspectWebp(bytes: Uint8Array, policy: ResolvedPolicy): InspectorResult {
  const view = createSafeDataView(bytes);
  const size = bytes.byteLength;

  if (!matchAscii(bytes, 0, "RIFF") || !matchAscii(bytes, WEBP_FOURCC_OFFSET, "WEBP")) {
    throw new MalformedError("Invalid WebP RIFF header");
  }
  ensureBounds(size, 0, WEBP_HEADER_MIN_SIZE, "WebP header");
  const riffSize = readUint32LE(view, RIFF_SIZE_OFFSET);
  if (riffSize < WEBP_MIN_RIFF_SIZE)
    throw new MalformedError("WebP RIFF size too small", { riffSize });
  const riffEndOffset = RIFF_HEADER_SIZE + riffSize;
  if (riffEndOffset > size) throw new MalformedError("WebP is truncated", { riffSize, size });

  const firstChunkType = readAscii(bytes, WEBP_FIRST_CHUNK_OFFSET, FOURCC_LENGTH);
  const firstChunkSize = readUint32LE(view, WEBP_FIRST_CHUNK_SIZE_OFFSET);
  ensureBounds(riffEndOffset, WEBP_FIRST_CHUNK_DATA_OFFSET, firstChunkSize, "WebP first chunk");

  const canvas =
    firstChunkType === "VP8 "
      ? readVp8Dimensions(bytes, view, WEBP_FIRST_CHUNK_DATA_OFFSET, firstChunkSize)
      : firstChunkType === "VP8L"
        ? readVp8lDimensions(view, WEBP_FIRST_CHUNK_DATA_OFFSET, firstChunkSize)
        : firstChunkType === "VP8X"
          ? readVp8xDimensions(view, WEBP_FIRST_CHUNK_DATA_OFFSET, firstChunkSize)
          : undefined;
  if (canvas === undefined) {
    throw new MalformedError("Unknown WebP chunk at offset 12", { chunk: firstChunkType });
  }
  const canvasCheck = checkDimensions(canvas.width, canvas.height, policy, "WebP");
  if (!canvasCheck.ok) return canvasCheck;
  const meta: VerdictMeta = canvasCheck.meta;

  const loop = new LoopGuard(WEBP_MAX_CHUNKS, "WebP chunk");
  let sawImageChunk = firstChunkType !== "VP8X";
  let totalFramePixels = 0;
  let offset = WEBP_FIRST_CHUNK_OFFSET;
  while (offset < riffEndOffset) {
    ensureBounds(riffEndOffset, offset, WEBP_CHUNK_HEADER_SIZE, "WebP chunk header");
    const chunkType = readAscii(bytes, offset, FOURCC_LENGTH);
    const chunkSize = readUint32LE(view, offset + FOURCC_LENGTH);
    const payloadOffset = offset + WEBP_CHUNK_HEADER_SIZE;
    ensureBounds(riffEndOffset, payloadOffset, chunkSize, "WebP chunk");
    const nextChunkOffset = nextRiffChunkOffset(payloadOffset, chunkSize, riffEndOffset);

    if (offset !== WEBP_FIRST_CHUNK_OFFSET) {
      const checked = inspectWebpFrameChunk(
        bytes,
        view,
        offset,
        chunkType,
        payloadOffset,
        chunkSize,
        policy,
      );
      if (checked.rejection !== undefined) return checked.rejection;
      if (checked.framePixels > 0) {
        totalFramePixels += checked.framePixels;
        const cumulativeRejection = checkCumulativePixels(totalFramePixels, policy, "WebP");
        if (cumulativeRejection !== undefined) return cumulativeRejection;
        sawImageChunk = true;
      }
    }
    loop.step(offset, nextChunkOffset);
    offset = nextChunkOffset;
  }

  if (!sawImageChunk) throw new MalformedError("WebP VP8X container has no image chunk");
  return finishWithTrailing(meta, riffEndOffset, size, policy, "WebP RIFF container");
}
