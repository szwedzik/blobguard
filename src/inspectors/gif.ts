/**
 * GIF inspector: header, logical screen dimensions, and a bounded block walk
 * to the trailer (validates frame dimensions and detects trailing data).
 */

import {
  LoopGuard,
  MalformedError,
  createSafeDataView,
  ensureBounds,
  matchAscii,
  readUint16LE,
  readUint8,
} from "../bytes.js";
import type { InspectorResult, ResolvedPolicy } from "../types.js";
import { checkCumulativePixels, checkDimensions, finishWithTrailing } from "./image.js";

/** Hard cap on blocks walked per GIF file. */
export const GIF_MAX_BLOCKS = 65536;

/** Combined length of the 6-byte GIF signature and 7-byte Logical Screen Descriptor. */
const GIF_HEADER_SIZE = 13;
/** Byte offset of the logical screen width inside the header. */
const GIF_WIDTH_OFFSET = 6;
/** Byte offset of the logical screen height inside the header. */
const GIF_HEIGHT_OFFSET = 8;
/** Byte offset of the Global Color Table packed flags byte. */
const GIF_PACKED_FIELD_OFFSET = 10;

/** Bit mask indicating presence of a global or local color table. */
const GIF_COLOR_TABLE_FLAG_MASK = 0x80;
/** Bit mask extracting the 3-bit color table size exponent `N` (`2^(N+1)` entries). */
const GIF_COLOR_TABLE_SIZE_MASK = 0x07;
/** Exponent bias defined by the GIF spec (`entries = 1 << (N + 1)`). */
const GIF_COLOR_TABLE_EXPONENT_OFFSET = 1;
/** Bytes per RGB palette entry inside a GIF color table. */
const GIF_RGB_BYTES_PER_ENTRY = 3;

/** Block introducer bytes defined by the GIF87a/GIF89a specification. */
const GIF_TRAILER_BYTE = 0x3b;
const GIF_EXTENSION_INTRODUCER = 0x21;
const GIF_IMAGE_DESCRIPTOR_INTRODUCER = 0x2c;
/** Length of an extension block header (`introducer` + `label`). */
const GIF_EXTENSION_HEADER_SIZE = 2;
/** Length of an Image Descriptor block. */
const GIF_IMAGE_DESCRIPTOR_SIZE = 10;
/** Offset of the frame width field relative to an Image Descriptor. */
const GIF_FRAME_WIDTH_OFFSET = 5;
/** Offset of the frame height field relative to an Image Descriptor. */
const GIF_FRAME_HEIGHT_OFFSET = 7;
/** Offset of the local color table packed flags byte relative to an Image Descriptor. */
const GIF_FRAME_PACKED_OFFSET = 9;
/** Byte length of the LZW minimum code size prefix before image sub-blocks. */
const GIF_LZW_MIN_CODE_SIZE_BYTES = 1;
/** Length byte that terminates a sequence of GIF data sub-blocks. */
const GIF_SUB_BLOCK_TERMINATOR = 0;

/**
 * Skip a sequence of length-prefixed GIF data sub-blocks starting at `startOffset`.
 *
 * @param bytes - Complete GIF byte buffer.
 * @param view - Bounds-scoped `DataView` over `bytes`.
 * @param startOffset - Offset of the first sub-block length byte.
 * @returns The byte offset immediately after the zero-length terminator byte.
 * @throws {MalformedError} If any sub-block is truncated or fails to advance.
 */
function skipSubBlocks(bytes: Uint8Array, view: DataView, startOffset: number): number {
  // Every sub-block consumes at least 1 byte, so the buffer length is a hard upper bound.
  const loop = new LoopGuard(bytes.length, "GIF sub-block");
  let offset = startOffset;
  for (;;) {
    const subBlockLength = readUint8(view, offset);
    if (subBlockLength === GIF_SUB_BLOCK_TERMINATOR) return offset + 1;
    const nextOffset = offset + 1 + subBlockLength;
    ensureBounds(bytes.length, offset + 1, subBlockLength, "GIF sub-block");
    loop.step(offset, nextOffset);
    offset = nextOffset;
  }
}

/**
 * Compute the byte size of a GIF global or local color table from its packed flags byte.
 *
 * @param packedFlags - Packed descriptor byte containing the table-present flag and size field.
 * @returns Byte size of the following RGB color table, or `0` if no table is present.
 */
function calculateColorTableByteSize(packedFlags: number): number {
  if ((packedFlags & GIF_COLOR_TABLE_FLAG_MASK) === 0) return 0;
  const entryCountExponent =
    (packedFlags & GIF_COLOR_TABLE_SIZE_MASK) + GIF_COLOR_TABLE_EXPONENT_OFFSET;
  return GIF_RGB_BYTES_PER_ENTRY * (1 << entryCountExponent);
}

/**
 * Validate a GIF image descriptor block, its optional local color table, and image sub-blocks.
 *
 * @param bytes - Complete GIF byte buffer.
 * @param view - Bounds-scoped `DataView` over `bytes`.
 * @param offset - Starting byte offset of the `0x2C` image descriptor.
 * @param policy - Resolved guard policy enforcing per-frame dimension caps.
 * @returns Frame pixel count, next offset after the sub-blocks, and any deferred rejection.
 * @throws {MalformedError} If the descriptor, frame dimensions, or image data are malformed/truncated.
 */
function inspectGifImageDescriptor(
  bytes: Uint8Array,
  view: DataView,
  offset: number,
  policy: ResolvedPolicy,
): {
  framePixels: number;
  nextOffset: number;
  rejection?: Extract<InspectorResult, { ok: false }>;
} {
  const size = bytes.byteLength;
  ensureBounds(size, offset, GIF_IMAGE_DESCRIPTOR_SIZE, "GIF image descriptor");
  const frameWidth = readUint16LE(view, offset + GIF_FRAME_WIDTH_OFFSET);
  const frameHeight = readUint16LE(view, offset + GIF_FRAME_HEIGHT_OFFSET);
  const frameDimensions = checkDimensions(frameWidth, frameHeight, policy, "GIF frame");
  const afterColorTableOffset =
    offset +
    GIF_IMAGE_DESCRIPTOR_SIZE +
    calculateColorTableByteSize(readUint8(view, offset + GIF_FRAME_PACKED_OFFSET));
  ensureBounds(size, afterColorTableOffset, GIF_LZW_MIN_CODE_SIZE_BYTES, "GIF image data");
  const nextOffset = skipSubBlocks(
    bytes,
    view,
    afterColorTableOffset + GIF_LZW_MIN_CODE_SIZE_BYTES,
  );
  return {
    framePixels: frameWidth * frameHeight,
    nextOffset,
    ...(frameDimensions.ok ? {} : { rejection: frameDimensions }),
  };
}

/**
 * Validate a GIF87a/GIF89a file's header, logical screen size, frame descriptors
 * (per-frame and cumulative animation pixel limits), and trailer.
 *
 * @param bytes - Untrusted GIF file bytes.
 * @param policy - Resolved guard policy enforcing dimension and trailing-data limits.
 * @returns An accepted result containing image metadata or a structured rejection result.
 * @throws {MalformedError} If the signature, header, blocks, image data, or trailer are invalid.
 */
export function inspectGif(bytes: Uint8Array, policy: ResolvedPolicy): InspectorResult {
  const view = createSafeDataView(bytes);
  const size = bytes.byteLength;

  if (!matchAscii(bytes, 0, "GIF87a") && !matchAscii(bytes, 0, "GIF89a")) {
    throw new MalformedError("Invalid GIF signature");
  }
  if (size < GIF_HEADER_SIZE) throw new MalformedError("GIF header is truncated", { size });

  const width = readUint16LE(view, GIF_WIDTH_OFFSET);
  const height = readUint16LE(view, GIF_HEIGHT_OFFSET);
  const screenDimensions = checkDimensions(width, height, policy, "GIF");
  // Defer dimension/pixel-flood rejections until the GIF structure reaches a valid frame
  // and trailer, so disguised scripts like `GIF89a;<?php...` report MALFORMED_FILE instead.
  let pendingRejection: Extract<InspectorResult, { ok: false }> | undefined = screenDimensions.ok
    ? undefined
    : screenDimensions;

  let offset =
    GIF_HEADER_SIZE + calculateColorTableByteSize(readUint8(view, GIF_PACKED_FIELD_OFFSET));
  ensureBounds(size, 0, offset, "GIF global color table");

  const loop = new LoopGuard(GIF_MAX_BLOCKS, "GIF block");
  let frameCount = 0;
  let totalFramePixels = 0;
  for (;;) {
    const introducerByte = readUint8(view, offset);
    let nextOffset: number;

    if (introducerByte === GIF_TRAILER_BYTE) {
      loop.step(offset, offset + 1);
      if (frameCount === 0) throw new MalformedError("GIF has no image data");
      if (pendingRejection !== undefined) return pendingRejection;
      return finishWithTrailing(
        (screenDimensions as Extract<typeof screenDimensions, { ok: true }>).meta,
        offset + 1,
        size,
        policy,
        "GIF trailer",
      );
    } else if (introducerByte === GIF_EXTENSION_INTRODUCER) {
      ensureBounds(size, offset, GIF_EXTENSION_HEADER_SIZE, "GIF extension");
      nextOffset = skipSubBlocks(bytes, view, offset + GIF_EXTENSION_HEADER_SIZE);
    } else if (introducerByte === GIF_IMAGE_DESCRIPTOR_INTRODUCER) {
      const frame = inspectGifImageDescriptor(bytes, view, offset, policy);
      pendingRejection ??= frame.rejection;
      totalFramePixels += frame.framePixels;
      pendingRejection ??= checkCumulativePixels(totalFramePixels, policy, "GIF");
      nextOffset = frame.nextOffset;
      frameCount++;
    } else {
      throw new MalformedError("Unknown GIF block", { offset, introducer: introducerByte });
    }

    loop.step(offset, nextOffset);
    offset = nextOffset;
  }
}
