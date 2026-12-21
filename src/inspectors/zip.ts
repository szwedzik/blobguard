/**
 * ZIP inspector: raw End-of-Central-Directory (EOCD) + Central Directory walk,
 * cross-checked against every Local File Header (LFH).
 *
 * Name, extra-field, and symlink helpers live in `./zip/names.ts`; LFH consistency,
 * overlap, and orphan checks live in `./zip/local.ts`.
 *
 * Security invariants:
 * - NEVER decompresses any entry.
 * - Fails closed on missing/ambiguous EOCD, out-of-bounds offsets, multi-disk
 *   headers, or any ZIP64 structure.
 * - Strictly advances cursor with `LoopGuard` on every Central Directory entry.
 */

import {
  LoopGuard,
  MalformedError,
  createSafeDataView,
  ensureBounds,
  readUint16LE,
  readUint32LE,
} from "../bytes.js";
import type { InspectorResult, ResolvedPolicy } from "../types.js";
import { checkLocalEntries } from "./zip/local.js";
import {
  FLAG_ENCRYPTED,
  FLAG_STRONG_ENCRYPTED,
  checkEntryName,
  checkExtraFields,
  isUnixSymlink,
  utf8NonFatal,
  type CentralDirectoryEntry,
  type ZipPolicy,
} from "./zip/names.js";

/** Little-endian ZIP record signatures. */
const EOCD_SIGNATURE = 0x06054b50;
const CD_SIGNATURE = 0x02014b50;
const ZIP64_EOCD_LOCATOR_SIGNATURE = 0x07064b50;
const EOCD_SIG_BYTE_0 = 0x50;
const EOCD_SIG_BYTE_1 = 0x4b;
const EOCD_SIG_BYTE_2 = 0x05;
const EOCD_SIG_BYTE_3 = 0x06;

/** Fixed record sizes and search windows defined by PKZIP APPNOTE. */
const EOCD_MIN_SIZE = 22;
const MAX_COMMENT_LENGTH = 0xffff;
const MAX_EOCD_WINDOW = EOCD_MIN_SIZE + MAX_COMMENT_LENGTH; // 65557 bytes
const CD_HEADER_SIZE = 46;
const ZIP64_EOCD_LOCATOR_SIZE = 20;
const RATIO_MIN_UNCOMPRESSED = 4096;
const RATIO_DECIMAL_PLACES = 1;

/** EOCD field offsets relative to `eocdOffset`. */
const EOCD_DISK_NUMBER_OFFSET = 4;
const EOCD_CD_DISK_OFFSET = 6;
const EOCD_DISK_ENTRIES_OFFSET = 8;
const EOCD_TOTAL_ENTRIES_OFFSET = 10;
const EOCD_CD_SIZE_OFFSET = 12;
const EOCD_CD_OFFSET_OFFSET = 16;
const EOCD_COMMENT_LENGTH_OFFSET = 20;

/** Central Directory entry field offsets relative to entry start. */
const CD_FLAGS_OFFSET = 8;
const CD_METHOD_OFFSET = 10;
const CD_COMPRESSED_SIZE_OFFSET = 20;
const CD_UNCOMPRESSED_SIZE_OFFSET = 24;
const CD_NAME_LENGTH_OFFSET = 28;
const CD_EXTRA_LENGTH_OFFSET = 30;
const CD_COMMENT_LENGTH_OFFSET = 32;
const CD_DISK_START_OFFSET = 34;
const CD_EXTERNAL_ATTRIBUTES_OFFSET = 38;
const CD_LOCAL_HEADER_OFFSET = 42;

/** ZIP64 sentinel values (unsupported; fail closed). */
const ZIP64_SENTINEL_16 = 0xffff;
const ZIP64_SENTINEL_32 = 0xffffffff;
const SINGLE_DISK_NUMBER = 0;
const METHOD_WINZIP_AES = 99;

interface EocdHeader {
  totalEntries: number;
  centralDirectoryOffset: number;
  centralDirectorySize: number;
}

/**
 * Scan backward within the last `min(size, 65557)` bytes for a unique EOCD record
 * whose declared comment length ends exactly at EOF.
 *
 * @param bytes - Complete ZIP archive byte buffer.
 * @param view - Bounds-scoped `DataView` over `bytes`.
 * @returns The zero-based byte offset of the EOCD signature.
 * @throws {MalformedError} If the buffer is too small, no valid EOCD exists, or more than one does.
 */
function findEocdOffset(bytes: Uint8Array, view: DataView): number {
  const size = bytes.byteLength;
  if (size < EOCD_MIN_SIZE) {
    throw new MalformedError("ZIP archive is smaller than minimum EOCD size", { size });
  }
  const minOffset = Math.max(0, size - MAX_EOCD_WINDOW);
  let eocdOffset: number | undefined;
  for (let pos = size - EOCD_MIN_SIZE; pos >= minOffset; pos--) {
    if (
      bytes[pos] === EOCD_SIG_BYTE_0 &&
      bytes[pos + 1] === EOCD_SIG_BYTE_1 &&
      bytes[pos + 2] === EOCD_SIG_BYTE_2 &&
      bytes[pos + 3] === EOCD_SIG_BYTE_3
    ) {
      const commentLength = readUint16LE(view, pos + EOCD_COMMENT_LENGTH_OFFSET);
      if (pos + EOCD_MIN_SIZE + commentLength === size) {
        if (eocdOffset !== undefined) {
          throw new MalformedError("Ambiguous ZIP archive with multiple EOCD records", {
            offsets: [pos, eocdOffset],
          });
        }
        eocdOffset = pos;
      }
    }
  }
  if (eocdOffset === undefined) {
    throw new MalformedError("Missing or corrupt ZIP End-of-Central-Directory record");
  }
  return eocdOffset;
}

/**
 * Parse and validate the ZIP End-of-Central-Directory record and its boundary invariants.
 *
 * @param bytes - Complete ZIP archive byte buffer.
 * @param view - Bounds-scoped `DataView` over `bytes`.
 * @returns Validated entry count and Central Directory offset/size.
 * @throws {MalformedError} If the EOCD record or Central Directory boundaries are invalid.
 */
function parseEocdHeader(bytes: Uint8Array, view: DataView): EocdHeader {
  const eocdOffset = findEocdOffset(bytes, view);
  if (readUint32LE(view, eocdOffset) !== EOCD_SIGNATURE) {
    throw new MalformedError("Invalid ZIP EOCD signature");
  }

  const diskNumber = readUint16LE(view, eocdOffset + EOCD_DISK_NUMBER_OFFSET);
  const centralDirectoryDisk = readUint16LE(view, eocdOffset + EOCD_CD_DISK_OFFSET);
  const diskEntries = readUint16LE(view, eocdOffset + EOCD_DISK_ENTRIES_OFFSET);
  const totalEntries = readUint16LE(view, eocdOffset + EOCD_TOTAL_ENTRIES_OFFSET);
  const centralDirectorySize = readUint32LE(view, eocdOffset + EOCD_CD_SIZE_OFFSET);
  const centralDirectoryOffset = readUint32LE(view, eocdOffset + EOCD_CD_OFFSET_OFFSET);

  if (
    diskNumber === ZIP64_SENTINEL_16 ||
    centralDirectoryDisk === ZIP64_SENTINEL_16 ||
    diskEntries === ZIP64_SENTINEL_16 ||
    totalEntries === ZIP64_SENTINEL_16 ||
    centralDirectorySize === ZIP64_SENTINEL_32 ||
    centralDirectoryOffset === ZIP64_SENTINEL_32
  ) {
    throw new MalformedError("Unsupported ZIP64 archive sentinel in EOCD");
  }
  if (
    diskNumber !== SINGLE_DISK_NUMBER ||
    centralDirectoryDisk !== SINGLE_DISK_NUMBER ||
    diskEntries !== totalEntries
  ) {
    throw new MalformedError("Multi-disk or inconsistent ZIP EOCD header", {
      diskNumber,
      cdDisk: centralDirectoryDisk,
      diskEntries,
      totalEntries,
    });
  }

  ensureBounds(eocdOffset, centralDirectoryOffset, centralDirectorySize, "ZIP central directory");
  if (centralDirectoryOffset + centralDirectorySize !== eocdOffset) {
    throw new MalformedError("ZIP central directory does not end at the EOCD record", {
      cdOffset: centralDirectoryOffset,
      cdSize: centralDirectorySize,
      eocdOffset,
    });
  }
  if (
    eocdOffset >= ZIP64_EOCD_LOCATOR_SIZE &&
    readUint32LE(view, eocdOffset - ZIP64_EOCD_LOCATOR_SIZE) === ZIP64_EOCD_LOCATOR_SIGNATURE
  ) {
    throw new MalformedError("Unsupported ZIP64 EOCD locator");
  }
  if (totalEntries === 0 && centralDirectorySize !== 0) {
    throw new MalformedError("Non-empty ZIP central directory for zero entries", {
      cdSize: centralDirectorySize,
    });
  }
  return { totalEntries, centralDirectoryOffset, centralDirectorySize };
}

/**
 * Enforce zero-compressed and per-entry compression-ratio bomb limits for a single entry.
 *
 * @param entryName - Decoded entry filename used in rejection diagnostics.
 * @param compressedSize - Declared compressed byte length.
 * @param uncompressedSize - Declared uncompressed byte length.
 * @param zipPolicy - Resolved ZIP policy limits.
 * @returns A `ZIP_BOMB_RATIO` rejection if the entry violates ratio limits, otherwise `undefined`.
 */
function checkEntryRatio(
  entryName: string,
  compressedSize: number,
  uncompressedSize: number,
  zipPolicy: ZipPolicy,
): InspectorResult | undefined {
  if (uncompressedSize <= 0) return undefined;
  if (compressedSize === 0) {
    return {
      ok: false,
      code: "ZIP_BOMB_RATIO",
      message: `ZIP entry "${entryName}" declares ${uncompressedSize} uncompressed bytes with 0 compressed bytes`,
      details: { entry: entryName, compressedSize, uncompressedSize },
    };
  }
  const entryRatio = uncompressedSize / compressedSize;
  if (uncompressedSize > RATIO_MIN_UNCOMPRESSED && entryRatio > zipPolicy.maxCompressionRatio) {
    return {
      ok: false,
      code: "ZIP_BOMB_RATIO",
      message: `ZIP entry "${entryName}" compression ratio (${entryRatio.toFixed(RATIO_DECIMAL_PLACES)}) exceeds maximum of ${zipPolicy.maxCompressionRatio}`,
      details: {
        entry: entryName,
        compressedSize,
        uncompressedSize,
        ratio: entryRatio,
        maxCompressionRatio: zipPolicy.maxCompressionRatio,
      },
    };
  }
  return undefined;
}

/**
 * Validate a Central Directory entry's encryption, name, extra fields, symlink mode, and ratio.
 *
 * @param bytes - Complete ZIP archive byte buffer.
 * @param view - Bounds-scoped `DataView` over `bytes`.
 * @param entry - Parsed Central Directory entry fields.
 * @param extraOffset - Byte offset of the entry's extra-field block.
 * @param extraLength - Length of the entry's extra-field block.
 * @param externalAttributes - External file attributes containing Unix mode bits.
 * @param entryIndex - Zero-based index of this entry for rejection details.
 * @param zipPolicy - Resolved ZIP policy limits and security flags.
 * @returns A rejection result if the entry violates policy, otherwise `undefined`.
 * @throws {MalformedError} If an extra field is malformed or carries ZIP64 data.
 */
function validateEntryPolicy(
  bytes: Uint8Array,
  view: DataView,
  entry: CentralDirectoryEntry,
  extraOffset: number,
  extraLength: number,
  externalAttributes: number,
  entryIndex: number,
  zipPolicy: ZipPolicy,
): InspectorResult | undefined {
  const isEncrypted =
    (entry.flags & FLAG_ENCRYPTED) !== 0 ||
    (entry.flags & FLAG_STRONG_ENCRYPTED) !== 0 ||
    entry.compressionMethod === METHOD_WINZIP_AES;
  if (zipPolicy.blockEncrypted && isEncrypted) {
    return {
      ok: false,
      code: "ZIP_ENCRYPTED_ENTRY",
      message: "ZIP archive contains an encrypted entry",
      details: { entryIndex, flags: entry.flags, method: entry.compressionMethod },
    };
  }
  const nameRejection = checkEntryName(entry.rawName, entry.entryName, zipPolicy);
  if (nameRejection !== undefined) return nameRejection;
  const extraRejection = checkExtraFields(bytes, view, extraOffset, extraLength, zipPolicy);
  if (extraRejection !== undefined) return extraRejection;
  if (zipPolicy.blockPathTraversal && isUnixSymlink(externalAttributes)) {
    return {
      ok: false,
      code: "ZIP_PATH_TRAVERSAL",
      message: `ZIP entry is a symbolic link: ${entry.entryName}`,
      details: { entry: entry.entryName, symlink: true },
    };
  }
  return checkEntryRatio(entry.entryName, entry.compressedSize, entry.uncompressedSize, zipPolicy);
}

/**
 * Parse and validate a single Central Directory entry starting at `offset`.
 *
 * @param bytes - Complete ZIP archive byte buffer.
 * @param view - Bounds-scoped `DataView` over `bytes`.
 * @param offset - Starting offset of the Central Directory entry.
 * @param centralDirectoryEnd - Exclusive end offset of the Central Directory.
 * @param entryIndex - Zero-based index of this entry for rejection details.
 * @param zipPolicy - Resolved ZIP policy limits and security flags.
 * @returns Either `{ entry, nextOffset }` or `{ rejection }`.
 * @throws {MalformedError} If the header, signature, ZIP64 sentinels, disk, name, or extra fields are invalid.
 */
function parseCentralDirectoryEntry(
  bytes: Uint8Array,
  view: DataView,
  offset: number,
  centralDirectoryEnd: number,
  entryIndex: number,
  zipPolicy: ZipPolicy,
):
  | { entry: CentralDirectoryEntry; nextOffset: number; rejection?: undefined }
  | { rejection: InspectorResult } {
  ensureBounds(centralDirectoryEnd, offset, CD_HEADER_SIZE, "ZIP central directory entry header");
  if (readUint32LE(view, offset) !== CD_SIGNATURE) {
    throw new MalformedError("Invalid ZIP central directory entry signature", { offset });
  }

  const flags = readUint16LE(view, offset + CD_FLAGS_OFFSET);
  const compressionMethod = readUint16LE(view, offset + CD_METHOD_OFFSET);
  const compressedSize = readUint32LE(view, offset + CD_COMPRESSED_SIZE_OFFSET);
  const uncompressedSize = readUint32LE(view, offset + CD_UNCOMPRESSED_SIZE_OFFSET);
  const nameLength = readUint16LE(view, offset + CD_NAME_LENGTH_OFFSET);
  const extraLength = readUint16LE(view, offset + CD_EXTRA_LENGTH_OFFSET);
  const commentLength = readUint16LE(view, offset + CD_COMMENT_LENGTH_OFFSET);
  const diskStart = readUint16LE(view, offset + CD_DISK_START_OFFSET);
  const externalAttributes = readUint32LE(view, offset + CD_EXTERNAL_ATTRIBUTES_OFFSET);
  const localHeaderOffset = readUint32LE(view, offset + CD_LOCAL_HEADER_OFFSET);

  if (
    compressedSize === ZIP64_SENTINEL_32 ||
    uncompressedSize === ZIP64_SENTINEL_32 ||
    localHeaderOffset === ZIP64_SENTINEL_32 ||
    diskStart === ZIP64_SENTINEL_16
  ) {
    throw new MalformedError("Unsupported ZIP64 sentinel in central directory entry", { offset });
  }
  if (diskStart !== SINGLE_DISK_NUMBER) {
    throw new MalformedError("Multi-disk ZIP entry is not supported", { offset, diskStart });
  }
  if (nameLength === 0) throw new MalformedError("ZIP entry has an empty filename", { offset });

  const entryRecordSize = CD_HEADER_SIZE + nameLength + extraLength + commentLength;
  ensureBounds(centralDirectoryEnd, offset, entryRecordSize, "ZIP central directory entry");

  const nameOffset = offset + CD_HEADER_SIZE;
  const rawName = bytes.subarray(nameOffset, nameOffset + nameLength);
  const entry: CentralDirectoryEntry = {
    entryName: utf8NonFatal.decode(rawName),
    rawName,
    flags,
    compressionMethod,
    compressedSize,
    uncompressedSize,
    localHeaderOffset,
  };
  const rejection = validateEntryPolicy(
    bytes,
    view,
    entry,
    nameOffset + nameLength,
    extraLength,
    externalAttributes,
    entryIndex,
    zipPolicy,
  );
  if (rejection !== undefined) return { rejection };
  return { entry, nextOffset: offset + entryRecordSize };
}

/**
 * Enforce aggregate compression ratios against both declared compressed bytes and real archive size.
 *
 * @param totalUncompressedBytes - Sum of declared uncompressed entry sizes.
 * @param totalCompressedBytes - Sum of declared compressed entry sizes.
 * @param archiveByteLength - Actual total byte length of the ZIP buffer.
 * @param zipPolicy - Resolved ZIP policy limits.
 * @returns A `ZIP_BOMB_RATIO` rejection if either ratio exceeds the limit, otherwise `undefined`.
 */
function checkAggregateRatio(
  totalUncompressedBytes: number,
  totalCompressedBytes: number,
  archiveByteLength: number,
  zipPolicy: ZipPolicy,
): InspectorResult | undefined {
  if (totalUncompressedBytes <= RATIO_MIN_UNCOMPRESSED) return undefined;
  const declaredRatio =
    totalCompressedBytes === 0
      ? Number.POSITIVE_INFINITY
      : totalUncompressedBytes / totalCompressedBytes;
  const archiveRatio = totalUncompressedBytes / archiveByteLength;
  if (
    declaredRatio > zipPolicy.maxCompressionRatio ||
    archiveRatio > zipPolicy.maxCompressionRatio
  ) {
    return {
      ok: false,
      code: "ZIP_BOMB_RATIO",
      message: `ZIP aggregate compression ratio exceeds maximum of ${zipPolicy.maxCompressionRatio}`,
      details: {
        compressedBytes: totalCompressedBytes,
        archiveBytes: archiveByteLength,
        uncompressedBytes: totalUncompressedBytes,
        ratio: Math.max(declaredRatio, archiveRatio),
        maxCompressionRatio: zipPolicy.maxCompressionRatio,
      },
    };
  }
  return undefined;
}

/**
 * Inspect a ZIP archive strictly through its EOCD, Central Directory and Local File Headers
 * without decompressing entries.
 *
 * @param bytes - Untrusted ZIP archive bytes.
 * @param policy - Resolved guard policy containing ZIP limits and security toggles.
 * @returns An accepted result with `{ zipEntries, zipUncompressedBytes }` or a structured rejection result.
 * @throws {MalformedError} If the EOCD, Central Directory, Local File Headers, or extra fields are invalid/unsupported.
 */
export function inspectZip(bytes: Uint8Array, policy: ResolvedPolicy): InspectorResult {
  const view = createSafeDataView(bytes);
  const { totalEntries, centralDirectoryOffset, centralDirectorySize } = parseEocdHeader(
    bytes,
    view,
  );
  const zipPolicy = policy.zip;
  if (totalEntries > zipPolicy.maxEntries) {
    return {
      ok: false,
      code: "ZIP_TOO_MANY_ENTRIES",
      message: `ZIP archive contains ${totalEntries} entries (max ${zipPolicy.maxEntries})`,
      details: { entries: totalEntries, maxEntries: zipPolicy.maxEntries },
    };
  }

  const centralDirectoryEnd = centralDirectoryOffset + centralDirectorySize;
  const loop = new LoopGuard(zipPolicy.maxEntries + 1, "ZIP central directory entry");
  const entries: CentralDirectoryEntry[] = [];
  let offset = centralDirectoryOffset;
  let totalUncompressedBytes = 0;
  let totalCompressedBytes = 0;

  while (offset < centralDirectoryEnd) {
    if (entries.length + 1 > zipPolicy.maxEntries) {
      return {
        ok: false,
        code: "ZIP_TOO_MANY_ENTRIES",
        message: `ZIP archive exceeds maximum of ${zipPolicy.maxEntries} entries`,
        details: { entries: entries.length + 1, maxEntries: zipPolicy.maxEntries },
      };
    }
    const parsed = parseCentralDirectoryEntry(
      bytes,
      view,
      offset,
      centralDirectoryEnd,
      entries.length,
      zipPolicy,
    );
    if (parsed.rejection !== undefined) return parsed.rejection;
    totalUncompressedBytes += parsed.entry.uncompressedSize;
    totalCompressedBytes += parsed.entry.compressedSize;
    if (totalUncompressedBytes > zipPolicy.maxUncompressedBytes) {
      return {
        ok: false,
        code: "ZIP_UNCOMPRESSED_TOO_LARGE",
        message: `ZIP uncompressed size (${totalUncompressedBytes} bytes) exceeds maximum of ${zipPolicy.maxUncompressedBytes} bytes`,
        details: {
          uncompressedBytes: totalUncompressedBytes,
          maxUncompressedBytes: zipPolicy.maxUncompressedBytes,
        },
      };
    }
    entries.push(parsed.entry);
    loop.step(offset, parsed.nextOffset);
    offset = parsed.nextOffset;
  }

  if (offset !== centralDirectoryEnd || entries.length !== totalEntries) {
    throw new MalformedError("ZIP central directory entry count does not match EOCD", {
      expected: totalEntries,
      actual: entries.length,
    });
  }
  const aggregateRejection = checkAggregateRatio(
    totalUncompressedBytes,
    totalCompressedBytes,
    bytes.byteLength,
    zipPolicy,
  );
  if (aggregateRejection !== undefined) return aggregateRejection;
  const localRejection = checkLocalEntries(bytes, view, entries, centralDirectoryOffset, zipPolicy);
  if (localRejection !== undefined) return localRejection;
  return {
    ok: true,
    meta: { zipEntries: totalEntries, zipUncompressedBytes: totalUncompressedBytes },
  };
}
