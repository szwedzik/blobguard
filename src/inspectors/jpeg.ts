/**
 * JPEG inspector: bounded marker walk through EOI, SOF dimension extraction,
 * trailing-data detection after EOI.
 */

import {
  LoopGuard,
  MalformedError,
  createSafeDataView,
  ensureBounds,
  readUint16BE,
} from "../bytes.js";
import type { InspectorResult, ResolvedPolicy, VerdictMeta } from "../types.js";
import { checkDimensions, finishWithTrailing } from "./image.js";

/** Hard cap on markers walked per JPEG file. */
export const JPEG_MAX_MARKERS = 4096;

/** Marker prefix byte (`0xFF`) that introduces every JPEG marker. */
const JPEG_MARKER_PREFIX = 0xff;
/** Byte-stuffed zero (`0xFF 0x00`) representing a literal `0xFF` inside entropy-coded data. */
const JPEG_STUFFED_ZERO = 0x00;
/** Start-of-Image marker code (`0xFF 0xD8`). */
const JPEG_SOI_MARKER = 0xd8;
/** End-of-Image marker code (`0xFF 0xD9`). */
const JPEG_EOI_MARKER = 0xd9;
/** Start-of-Scan marker code (`0xFF 0xDA`). */
const JPEG_SOS_MARKER = 0xda;
/** Temporary private-use marker (`0xFF 0x01`), standalone with no length field. */
const JPEG_TEM_MARKER = 0x01;
/** Restart marker range (`RST0`–`RST7`, `0xD0`–`0xD7`). */
const JPEG_RST_MIN = 0xd0;
const JPEG_RST_MAX = 0xd7;
/** Start-of-Frame marker range (`SOF0`–`SOF15`, excluding `DHT`, `JPG`, `DAC`). */
const JPEG_SOF_MIN = 0xc0;
const JPEG_SOF_MAX = 0xcf;
/** Define Huffman Table marker (`DHT`, excluded from SOF range). */
const JPEG_DHT_MARKER = 0xc4;
/** JPEG extension marker (`JPG`, excluded from SOF range). */
const JPEG_JPG_EXTENSION_MARKER = 0xc8;
/** Define Arithmetic Coding marker (`DAC`, excluded from SOF range). */
const JPEG_DAC_MARKER = 0xcc;

/** Minimum byte length required for a JPEG file to hold SOI + any trailing marker. */
const JPEG_MIN_FILE_SIZE = 4;
/** Byte offset of the first marker after the 2-byte SOI marker. */
const JPEG_FIRST_MARKER_OFFSET = 2;
/** Minimum valid JPEG segment length (the 2-byte length field includes itself). */
const JPEG_MIN_SEGMENT_LENGTH = 2;
/** Minimum SOF segment length needed to contain precision, height, and width fields. */
const JPEG_MIN_SOF_LENGTH = 8;
/** Offset of the 16-bit height field relative to the start of a segment's length field. */
const JPEG_SOF_HEIGHT_OFFSET = 3;
/** Offset of the 16-bit width field relative to the start of a segment's length field. */
const JPEG_SOF_WIDTH_OFFSET = 5;
/** Byte stride skipped for a stuffed `0xFF 0x00` or restart marker inside entropy data. */
const JPEG_STUFFED_PAIR_LENGTH = 2;

/**
 * Check whether a JPEG marker code is a Start-of-Frame (`SOFn`) marker carrying image dimensions.
 *
 * Includes baseline (`C0`), extended sequential (`C1`), progressive (`C2`), and lossless,
 * hierarchical, and arithmetic variants so none can slip past pixel-flood enforcement.
 *
 * @param marker - Second byte of the JPEG marker (following `0xFF`).
 * @returns `true` if `marker` is an `SOFn` marker, otherwise `false`.
 */
function isSofMarker(marker: number): boolean {
  return (
    marker >= JPEG_SOF_MIN &&
    marker <= JPEG_SOF_MAX &&
    marker !== JPEG_DHT_MARKER &&
    marker !== JPEG_JPG_EXTENSION_MARKER &&
    marker !== JPEG_DAC_MARKER
  );
}

/**
 * Check whether a JPEG marker is standalone (has no trailing 16-bit length field).
 *
 * @param marker - Second byte of the JPEG marker (following `0xFF`).
 * @returns `true` for restart markers (`RST0`–`RST7`) and `TEM` (`0x01`).
 */
function isStandaloneMarker(marker: number): boolean {
  return (marker >= JPEG_RST_MIN && marker <= JPEG_RST_MAX) || marker === JPEG_TEM_MARKER;
}

/**
 * Skip entropy-coded scan data starting at `startOffset` and locate the next real marker's `0xFF`.
 *
 * @param bytes - Complete JPEG byte buffer.
 * @param startOffset - First byte of entropy-coded data immediately after the SOS header.
 * @returns Byte offset of the next real marker's `0xFF` prefix.
 * @throws {MalformedError} If the buffer ends before a terminating marker is encountered.
 */
function skipEntropyData(bytes: Uint8Array, startOffset: number): number {
  const size = bytes.length;
  let scanOffset = startOffset;
  while (scanOffset < size) {
    if (bytes[scanOffset] !== JPEG_MARKER_PREFIX) {
      scanOffset++;
      continue;
    }
    const nextByte = bytes[scanOffset + 1];
    if (nextByte === undefined) break;
    if (nextByte === JPEG_STUFFED_ZERO || (nextByte >= JPEG_RST_MIN && nextByte <= JPEG_RST_MAX)) {
      scanOffset += JPEG_STUFFED_PAIR_LENGTH; // Byte stuffing or restart marker
    } else if (nextByte === JPEG_MARKER_PREFIX) {
      scanOffset += 1; // Fill byte
    } else {
      return scanOffset;
    }
  }
  throw new MalformedError("JPEG scan data is truncated (no EOI)");
}

/**
 * Validate a JPEG file via a bounded marker walk that always runs through `EOI`, enforcing
 * a single SOF, SOF dimension/pixel limits, at least one SOS scan, and trailing-data
 * handling after `EOI` (rejected or reported as a warning per `image.rejectTrailingData`).
 *
 * @param bytes - Untrusted JPEG file bytes.
 * @param policy - Resolved guard policy enforcing dimension and trailing-data limits.
 * @returns An accepted result containing image metadata or a structured rejection result.
 * @throws {MalformedError} If markers, segment lengths, SOF header, SOS, or EOI are malformed/missing.
 */
export function inspectJpeg(bytes: Uint8Array, policy: ResolvedPolicy): InspectorResult {
  const view = createSafeDataView(bytes);
  const size = bytes.byteLength;

  if (
    size < JPEG_MIN_FILE_SIZE ||
    bytes[0] !== JPEG_MARKER_PREFIX ||
    bytes[1] !== JPEG_SOI_MARKER
  ) {
    throw new MalformedError("Invalid JPEG SOI marker");
  }

  const loop = new LoopGuard(JPEG_MAX_MARKERS, "JPEG marker");
  let meta: VerdictMeta | undefined;
  let sawScan = false;
  let offset = JPEG_FIRST_MARKER_OFFSET;

  while (offset < size) {
    if (bytes[offset] !== JPEG_MARKER_PREFIX) {
      throw new MalformedError("Expected JPEG marker", { offset });
    }

    // Skip any number of 0xFF fill bytes before the marker code.
    let cursor = offset;
    while (cursor < size && bytes[cursor] === JPEG_MARKER_PREFIX) cursor++;
    if (cursor >= size) throw new MalformedError("Truncated JPEG marker", { offset });
    const marker = bytes[cursor] as number;
    cursor++;

    if (marker === JPEG_STUFFED_ZERO) {
      throw new MalformedError("Unexpected stuffed byte outside scan", { offset });
    }
    if (marker === JPEG_SOI_MARKER) {
      throw new MalformedError("Unexpected second SOI marker", { offset });
    }

    if (marker === JPEG_EOI_MARKER) {
      loop.step(offset, cursor);
      if (meta === undefined) {
        throw new MalformedError("JPEG reached EOI without a SOF frame header");
      }
      if (!sawScan) throw new MalformedError("JPEG reached EOI without a SOS scan");
      return finishWithTrailing(meta, cursor, size, policy, "JPEG EOI");
    }

    if (isStandaloneMarker(marker)) {
      loop.step(offset, cursor);
      offset = cursor;
      continue;
    }

    // Segment with a 16-bit big-endian length that includes the length field itself.
    const segmentLength = readUint16BE(view, cursor);
    if (segmentLength < JPEG_MIN_SEGMENT_LENGTH) {
      throw new MalformedError("Invalid JPEG segment length", { offset, length: segmentLength });
    }
    ensureBounds(size, cursor, segmentLength, "JPEG segment");
    let nextOffset = cursor + segmentLength;

    if (isSofMarker(marker)) {
      if (meta !== undefined) {
        throw new MalformedError("Multiple JPEG SOF markers", { offset });
      }
      if (segmentLength < JPEG_MIN_SOF_LENGTH) {
        throw new MalformedError("JPEG SOF segment too short", { offset, length: segmentLength });
      }
      const height = readUint16BE(view, cursor + JPEG_SOF_HEIGHT_OFFSET);
      const width = readUint16BE(view, cursor + JPEG_SOF_WIDTH_OFFSET);
      const dimensionCheck = checkDimensions(width, height, policy, "JPEG");
      if (!dimensionCheck.ok) return dimensionCheck;
      meta = dimensionCheck.meta;
    } else if (marker === JPEG_SOS_MARKER) {
      if (meta === undefined) throw new MalformedError("JPEG SOS before SOF", { offset });
      sawScan = true;
      nextOffset = skipEntropyData(bytes, nextOffset);
    }

    loop.step(offset, nextOffset);
    offset = nextOffset;
  }

  throw new MalformedError(
    meta === undefined ? "JPEG has no SOF frame header" : "JPEG is missing EOI",
  );
}
