/**
 * Local File Header (LFH) cross-checks, overlap detection (Fifield bombs),
 * and orphan LFH scanning for ZIP archives.
 */

import {
  MalformedError,
  ensureBounds,
  indexOfBytes,
  matchBytes,
  readUint16LE,
  readUint32LE,
} from "../../bytes.js";
import {
  FLAG_DATA_DESCRIPTOR,
  FLAG_ENCRYPTED,
  FLAG_STRONG_ENCRYPTED,
  checkExtraFields,
  type CentralDirectoryEntry,
  type ZipPolicy,
  type ZipRejection,
} from "./names.js";

const LOCAL_SIGNATURE = 0x04034b50;
const LOCAL_SIGNATURE_BYTES = [0x50, 0x4b, 0x03, 0x04] as const;
const DATA_DESCRIPTOR_SIGNATURE_BYTES = [0x50, 0x4b, 0x07, 0x08] as const;

const LOCAL_HEADER_SIZE = 30;
const DATA_DESCRIPTOR_SIZE = 12;
const DATA_DESCRIPTOR_SIGNED_SIZE = 16;

const LFH_FLAGS_OFFSET = 6;
const LFH_METHOD_OFFSET = 8;
const LFH_COMPRESSED_SIZE_OFFSET = 18;
const LFH_UNCOMPRESSED_SIZE_OFFSET = 22;
const LFH_NAME_LENGTH_OFFSET = 26;
const LFH_EXTRA_LENGTH_OFFSET = 28;

/** Flags that must be identical in the Central Directory and Local File Header. */
const LFH_CONSISTENT_FLAGS = FLAG_ENCRYPTED | FLAG_DATA_DESCRIPTOR | FLAG_STRONG_ENCRYPTED;

/** Byte range `[start, end)` occupied by one entry's LFH, data and optional Data Descriptor. */
interface EntryExtent {
  readonly start: number;
  readonly end: number;
  readonly entryName: string;
}

/**
 * Verify that a Local File Header's flags, method, filename, and sizes match its Central Directory entry.
 *
 * @param bytes - Complete ZIP archive byte buffer.
 * @param view - Bounds-scoped `DataView` over `bytes`.
 * @param entry - Central Directory record of the entry.
 * @param centralDirectoryOffset - Exclusive upper bound for local header data.
 * @returns Header layout fields needed to continue checking extra fields and entry data.
 * @throws {MalformedError} If any LFH field is missing, out of bounds, or inconsistent with the CD.
 */
function verifyLocalHeaderFields(
  bytes: Uint8Array,
  view: DataView,
  entry: CentralDirectoryEntry,
  centralDirectoryOffset: number,
): { nameOffset: number; localNameLength: number; localExtraLength: number; usesDd: boolean } {
  const headerOffset = entry.localHeaderOffset;
  const errorDetails = { entry: entry.entryName, localHeaderOffset: headerOffset };
  ensureBounds(centralDirectoryOffset, headerOffset, LOCAL_HEADER_SIZE, "ZIP local file header");
  if (readUint32LE(view, headerOffset) !== LOCAL_SIGNATURE) {
    throw new MalformedError("Invalid ZIP local file header signature", errorDetails);
  }

  const localFlags = readUint16LE(view, headerOffset + LFH_FLAGS_OFFSET);
  const localMethod = readUint16LE(view, headerOffset + LFH_METHOD_OFFSET);
  const localCompressedSize = readUint32LE(view, headerOffset + LFH_COMPRESSED_SIZE_OFFSET);
  const localUncompressedSize = readUint32LE(view, headerOffset + LFH_UNCOMPRESSED_SIZE_OFFSET);
  const localNameLength = readUint16LE(view, headerOffset + LFH_NAME_LENGTH_OFFSET);
  const localExtraLength = readUint16LE(view, headerOffset + LFH_EXTRA_LENGTH_OFFSET);

  if ((localFlags & LFH_CONSISTENT_FLAGS) !== (entry.flags & LFH_CONSISTENT_FLAGS)) {
    throw new MalformedError("ZIP local header flags do not match central directory", errorDetails);
  }
  if (localMethod !== entry.compressionMethod) {
    throw new MalformedError(
      "ZIP local header compression method does not match central directory",
      errorDetails,
    );
  }

  const nameOffset = headerOffset + LOCAL_HEADER_SIZE;
  ensureBounds(centralDirectoryOffset, nameOffset, localNameLength, "ZIP local file name");
  if (localNameLength !== entry.rawName.length || !matchBytes(bytes, nameOffset, entry.rawName)) {
    throw new MalformedError(
      "ZIP local header filename does not match central directory",
      errorDetails,
    );
  }

  const usesDd = (entry.flags & FLAG_DATA_DESCRIPTOR) !== 0;
  const sizesConsistent = usesDd
    ? (localCompressedSize === 0 || localCompressedSize === entry.compressedSize) &&
      (localUncompressedSize === 0 || localUncompressedSize === entry.uncompressedSize)
    : localCompressedSize === entry.compressedSize &&
      localUncompressedSize === entry.uncompressedSize;
  if (!sizesConsistent) {
    throw new MalformedError("ZIP local header sizes do not match central directory", errorDetails);
  }

  return { nameOffset, localNameLength, localExtraLength, usesDd };
}

/**
 * Parse one entry's Local File Header, verify consistency with its Central Directory record,
 * and return the byte range it occupies.
 *
 * @param bytes - Complete ZIP archive byte buffer.
 * @param view - Bounds-scoped `DataView` over `bytes`.
 * @param entry - Central Directory record of the entry.
 * @param centralDirectoryOffset - Exclusive upper bound for local header data.
 * @param zipPolicy - Resolved ZIP policy.
 * @returns The entry's extent, or a rejection result if an LFH Unicode Path violates policy.
 * @throws {MalformedError} If the LFH, extra fields, data, or descriptor are malformed or out of bounds.
 */
function readLocalEntryExtent(
  bytes: Uint8Array,
  view: DataView,
  entry: CentralDirectoryEntry,
  centralDirectoryOffset: number,
  zipPolicy: ZipPolicy,
): EntryExtent | ZipRejection {
  const { nameOffset, localNameLength, localExtraLength, usesDd } = verifyLocalHeaderFields(
    bytes,
    view,
    entry,
    centralDirectoryOffset,
  );
  const extraOffset = nameOffset + localNameLength;
  ensureBounds(centralDirectoryOffset, extraOffset, localExtraLength, "ZIP local extra field");
  const extraRejection = checkExtraFields(bytes, view, extraOffset, localExtraLength, zipPolicy);
  if (extraRejection !== undefined) return extraRejection;

  const dataOffset = extraOffset + localExtraLength;
  ensureBounds(centralDirectoryOffset, dataOffset, entry.compressedSize, "ZIP entry data");
  let entryEnd = dataOffset + entry.compressedSize;
  if (usesDd) {
    const descriptorSize = matchBytes(bytes, entryEnd, DATA_DESCRIPTOR_SIGNATURE_BYTES)
      ? DATA_DESCRIPTOR_SIGNED_SIZE
      : DATA_DESCRIPTOR_SIZE;
    ensureBounds(centralDirectoryOffset, entryEnd, descriptorSize, "ZIP data descriptor");
    entryEnd += descriptorSize;
  }
  return { start: entry.localHeaderOffset, end: entryEnd, entryName: entry.entryName };
}

/**
 * Reject a Local File Header signature inside a byte range no Central Directory entry references.
 *
 * @param bytes - Complete ZIP archive byte buffer.
 * @param gapStart - Inclusive start of the unreferenced range.
 * @param gapEnd - Exclusive end of the unreferenced range.
 * @throws {MalformedError} If `PK\x03\x04` occurs within `[gapStart, gapEnd)`.
 */
function throwOnOrphanLocalHeader(bytes: Uint8Array, gapStart: number, gapEnd: number): void {
  const orphanOffset = indexOfBytes(bytes, LOCAL_SIGNATURE_BYTES, gapStart, gapEnd);
  if (orphanOffset >= 0) {
    throw new MalformedError(
      "ZIP contains a local file header not referenced by the central directory",
      { offset: orphanOffset },
    );
  }
}

/**
 * Verify every entry's Local File Header, reject overlapping entry data, and reject
 * unreferenced Local File Headers hidden in gaps between referenced entries.
 *
 * @param bytes - Complete ZIP archive byte buffer.
 * @param view - Bounds-scoped `DataView` over `bytes`.
 * @param entries - Central Directory records.
 * @param centralDirectoryOffset - Offset where the Central Directory starts.
 * @param zipPolicy - Resolved ZIP policy.
 * @returns A rejection result (`ZIP_BOMB_RATIO` for overlaps, or a name-policy code), otherwise `undefined`.
 * @throws {MalformedError} If any LFH is inconsistent or an orphan LFH is present.
 */
export function checkLocalEntries(
  bytes: Uint8Array,
  view: DataView,
  entries: readonly CentralDirectoryEntry[],
  centralDirectoryOffset: number,
  zipPolicy: ZipPolicy,
): ZipRejection | undefined {
  const extents: EntryExtent[] = [];
  for (const entry of entries) {
    const extent = readLocalEntryExtent(bytes, view, entry, centralDirectoryOffset, zipPolicy);
    if ("ok" in extent) return extent;
    extents.push(extent);
  }
  extents.sort((left, right) => left.start - right.start);

  let gapStart = 0;
  for (const extent of extents) {
    if (gapStart > extent.start) {
      return {
        ok: false,
        code: "ZIP_BOMB_RATIO",
        message: `ZIP entry "${extent.entryName}" overlaps the data of another entry`,
        details: { entry: extent.entryName, offset: extent.start },
      };
    }
    throwOnOrphanLocalHeader(bytes, gapStart, extent.start);
    gapStart = extent.end;
  }
  throwOnOrphanLocalHeader(bytes, gapStart, centralDirectoryOffset);
  return undefined;
}
