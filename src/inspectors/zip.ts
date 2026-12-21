/**
 * ZIP inspector: raw End-of-Central-Directory (EOCD) + Central Directory walk,
 * cross-checked against every Local File Header (LFH).
 *
 * Security invariants:
 * - NEVER decompresses any entry.
 * - Fails closed on missing/ambiguous EOCD, out-of-bounds offsets, multi-disk
 *   headers, ZIP64 sentinels (0xFFFF / 0xFFFFFFFF), ZIP64 extra fields, or a
 *   ZIP64 EOCD locator.
 * - Every Central Directory entry must agree with its LFH (name, method,
 *   encryption flags, sizes), entry data must not overlap (Fifield-style
 *   overlapping bombs), and no unreferenced LFH may hide between entries.
 * - Strictly advances cursor with LoopGuard on every Central Directory entry
 *   and every extra-field record.
 */

import {
  LoopGuard,
  MalformedError,
  createSafeDataView,
  ensureBounds,
  indexOfBytes,
  matchBytes,
  readUint16LE,
  readUint32LE,
} from "../bytes.js";
import type { InspectorResult, ResolvedPolicy } from "../types.js";

/** Little-endian ZIP record signatures. */
const EOCD_SIGNATURE = 0x06054b50;
const CD_SIGNATURE = 0x02014b50;
const LOCAL_SIGNATURE = 0x04034b50;
const ZIP64_EOCD_LOCATOR_SIGNATURE = 0x07064b50;
/** Raw byte values of the EOCD signature (`PK\x05\x06`). */
const EOCD_SIG_BYTE_0 = 0x50;
const EOCD_SIG_BYTE_1 = 0x4b;
const EOCD_SIG_BYTE_2 = 0x05;
const EOCD_SIG_BYTE_3 = 0x06;
/** Raw byte values of the Local File Header signature (`PK\x03\x04`). */
const LOCAL_SIGNATURE_BYTES = [0x50, 0x4b, 0x03, 0x04] as const;
/** Raw byte values of the optional Data Descriptor signature (`PK\x07\x08`). */
const DATA_DESCRIPTOR_SIGNATURE_BYTES = [0x50, 0x4b, 0x07, 0x08] as const;

/** Fixed record sizes and search windows defined by the PKZIP APPNOTE specification. */
const EOCD_MIN_SIZE = 22;
const MAX_COMMENT_LENGTH = 0xffff;
const MAX_EOCD_WINDOW = EOCD_MIN_SIZE + MAX_COMMENT_LENGTH; // 65557 bytes
const CD_HEADER_SIZE = 46;
const LOCAL_HEADER_SIZE = 30;
const ZIP64_EOCD_LOCATOR_SIZE = 20;
/** Data Descriptor size without (`crc` + 2 sizes) and with the optional 4-byte signature. */
const DATA_DESCRIPTOR_SIZE = 12;
const DATA_DESCRIPTOR_SIGNED_SIZE = 16;
/** Minimum uncompressed size (4 KiB) above which compression-ratio checks apply. */
const RATIO_MIN_UNCOMPRESSED = 4096;

/** EOCD record field offsets relative to `eocdOffset`. */
const EOCD_DISK_NUMBER_OFFSET = 4;
const EOCD_CD_DISK_OFFSET = 6;
const EOCD_DISK_ENTRIES_OFFSET = 8;
const EOCD_TOTAL_ENTRIES_OFFSET = 10;
const EOCD_CD_SIZE_OFFSET = 12;
const EOCD_CD_OFFSET_OFFSET = 16;
const EOCD_COMMENT_LENGTH_OFFSET = 20;

/** Central Directory entry header field offsets relative to the entry start offset. */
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

/** Local File Header field offsets relative to the header start offset. */
const LFH_FLAGS_OFFSET = 6;
const LFH_METHOD_OFFSET = 8;
const LFH_COMPRESSED_SIZE_OFFSET = 18;
const LFH_UNCOMPRESSED_SIZE_OFFSET = 22;
const LFH_NAME_LENGTH_OFFSET = 26;
const LFH_EXTRA_LENGTH_OFFSET = 28;

/** Extra-field record framing (`headerId` uint16 + `dataSize` uint16). */
const EXTRA_FIELD_HEADER_SIZE = 4;
const EXTRA_FIELD_SIZE_OFFSET = 2;
/** Upper bound on extra-field records in one block: a 65535-byte block of empty records. */
const MAX_EXTRA_FIELD_RECORDS = Math.ceil(MAX_COMMENT_LENGTH / EXTRA_FIELD_HEADER_SIZE);
/** ZIP64 Extended Information extra field (unsupported; fail closed). */
const EXTRA_ZIP64_HEADER_ID = 0x0001;
/** Info-ZIP Unicode Path extra field: `version(1) + nameCrc32(4) + utf8Path`. */
const EXTRA_UNICODE_PATH_HEADER_ID = 0x7075;
const UNICODE_PATH_PREFIX_SIZE = 5;

/** ZIP64 sentinel values indicating extended 64-bit fields (unsupported; fail closed). */
const ZIP64_SENTINEL_16 = 0xffff;
const ZIP64_SENTINEL_32 = 0xffffffff;
/** Expected disk index for single-disk ZIP archives. */
const SINGLE_DISK_NUMBER = 0;

/** General-purpose bit flag for traditional PKWARE encryption (bit 0). */
const FLAG_ENCRYPTED = 0x0001;
/** General-purpose bit flag for sizes/CRC deferred to a trailing Data Descriptor (bit 3). */
const FLAG_DATA_DESCRIPTOR = 0x0008;
/** General-purpose bit flag for strong encryption (bit 6). */
const FLAG_STRONG_ENCRYPTED = 0x0040;
/** Flags that must be identical in the Central Directory and the Local File Header. */
const LFH_CONSISTENT_FLAGS = FLAG_ENCRYPTED | FLAG_DATA_DESCRIPTOR | FLAG_STRONG_ENCRYPTED;
/** Compression method ID indicating WinZip AE-x encrypted entries. */
const METHOD_WINZIP_AES = 99;

/** Unix `st_mode` lives in the high 16 bits of the external file attributes. */
const UNIX_MODE_SHIFT = 16;
/** Unix file-type mask (`S_IFMT`) and symbolic-link type (`S_IFLNK`). */
const UNIX_FILE_TYPE_MASK = 0o170000;
const UNIX_SYMLINK_TYPE = 0o120000;

/** Character code constants used for path-traversal detection. */
const BYTE_NUL = 0x00;
const CHAR_SLASH = 0x2f;
const CHAR_BACKSLASH = 0x5c;
const CHAR_DOT = 0x2e;
const CHAR_COLON = 0x3a;
const ASCII_UPPER_A = 0x41;
const ASCII_UPPER_Z = 0x5a;
const ASCII_LOWER_A = 0x61;
const ASCII_LOWER_Z = 0x7a;
/** Minimum length for a Windows drive prefix such as `"C:"`. */
const WINDOWS_DRIVE_PREFIX_MIN_LENGTH = 2;
/** Character length of the parent-directory traversal segment `".."`. */
const PARENT_DIR_SEGMENT_LENGTH = 2;
/** Number of decimal digits displayed when formatting compression ratios. */
const RATIO_DECIMAL_PLACES = 1;

const NESTED_ARCHIVE_EXTENSIONS = [
  ".zip",
  ".tar",
  ".gz",
  ".tgz",
  ".rar",
  ".7z",
  ".jar",
  ".apk",
] as const;

const utf8NonFatal = new TextDecoder("utf-8", { fatal: false });

type ZipPolicy = ResolvedPolicy["zip"];
type ZipRejection = Extract<InspectorResult, { ok: false }>;

/** Central Directory fields that must later be cross-checked against the Local File Header. */
interface CentralDirectoryEntry {
  readonly entryName: string;
  readonly rawName: Uint8Array;
  readonly flags: number;
  readonly compressionMethod: number;
  readonly compressedSize: number;
  readonly uncompressedSize: number;
  readonly localHeaderOffset: number;
}

/** Byte range `[start, end)` occupied by one entry's LFH, data and optional Data Descriptor. */
interface EntryExtent {
  readonly start: number;
  readonly end: number;
  readonly entryName: string;
}

/**
 * Check whether a character code is an ASCII letter (`'A'`–`'Z'` or `'a'`–`'z'`).
 *
 * @param charCode - UTF-16 code unit to test.
 * @returns `true` if `charCode` is an ASCII letter, otherwise `false`.
 */
function isAsciiAlpha(charCode: number): boolean {
  return (
    (charCode >= ASCII_UPPER_A && charCode <= ASCII_UPPER_Z) ||
    (charCode >= ASCII_LOWER_A && charCode <= ASCII_LOWER_Z)
  );
}

/**
 * Scan backward within the last `min(size, 65557)` bytes for an EOCD record
 * whose declared comment length ends exactly at EOF.
 *
 * The whole window is scanned so that a second valid-looking EOCD (for example
 * one smuggled inside the archive comment) is reported as ambiguous instead of
 * letting different parsers pick different Central Directories.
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
  for (
    let candidateOffset = size - EOCD_MIN_SIZE;
    candidateOffset >= minOffset;
    candidateOffset--
  ) {
    if (
      bytes[candidateOffset] === EOCD_SIG_BYTE_0 &&
      bytes[candidateOffset + 1] === EOCD_SIG_BYTE_1 &&
      bytes[candidateOffset + 2] === EOCD_SIG_BYTE_2 &&
      bytes[candidateOffset + 3] === EOCD_SIG_BYTE_3
    ) {
      const commentLength = readUint16LE(view, candidateOffset + EOCD_COMMENT_LENGTH_OFFSET);
      if (candidateOffset + EOCD_MIN_SIZE + commentLength === size) {
        if (eocdOffset !== undefined) {
          throw new MalformedError("Ambiguous ZIP archive with multiple EOCD records", {
            offsets: [candidateOffset, eocdOffset],
          });
        }
        eocdOffset = candidateOffset;
      }
    }
  }
  if (eocdOffset === undefined) {
    throw new MalformedError("Missing or corrupt ZIP End-of-Central-Directory record");
  }
  return eocdOffset;
}

/**
 * Check whether a ZIP entry name attempts path traversal, absolute paths, drive prefixes, or null injection.
 *
 * @param rawName - Raw filename bytes read directly from the archive.
 * @param decodedName - UTF-8 decoded entry name string.
 * @returns `true` if the entry path is unsafe, otherwise `false`.
 */
function hasPathTraversal(rawName: Uint8Array, decodedName: string): boolean {
  for (let byteIndex = 0; byteIndex < rawName.length; byteIndex++) {
    if (rawName[byteIndex] === BYTE_NUL) return true;
  }
  if (decodedName.includes("\0")) return true;
  if (decodedName.startsWith("/") || decodedName.startsWith("\\")) return true;
  // Windows drive letter prefix (e.g. "C:foo", "C:/foo", "C:\foo").
  if (
    decodedName.length >= WINDOWS_DRIVE_PREFIX_MIN_LENGTH &&
    isAsciiAlpha(decodedName.charCodeAt(0)) &&
    decodedName.charCodeAt(1) === CHAR_COLON
  ) {
    return true;
  }
  // Check every `/`- or `\`-delimited segment for `..`.
  let segmentStart = 0;
  for (let charIndex = 0; charIndex <= decodedName.length; charIndex++) {
    const charCode =
      charIndex < decodedName.length ? decodedName.charCodeAt(charIndex) : CHAR_SLASH;
    if (charCode === CHAR_SLASH || charCode === CHAR_BACKSLASH) {
      if (
        charIndex - segmentStart === PARENT_DIR_SEGMENT_LENGTH &&
        decodedName.charCodeAt(segmentStart) === CHAR_DOT &&
        decodedName.charCodeAt(segmentStart + 1) === CHAR_DOT
      ) {
        return true;
      }
      segmentStart = charIndex + 1;
    }
  }
  return false;
}

/**
 * Check whether a ZIP entry name ends with a blocked nested archive extension.
 *
 * Strips trailing `/`, `\`, `.` and whitespace before comparing extensions so
 * tricks such as `inner.zip/` or `bomb.zip.` (Windows drops trailing dots) cannot
 * bypass the check. The strip is a single linear backward scan.
 *
 * @param decodedName - UTF-8 decoded entry name string.
 * @returns `true` if the entry ends with a nested archive extension, otherwise `false`.
 */
function isNestedArchiveName(decodedName: string): boolean {
  const lowerName = decodedName.toLowerCase();
  let endIndex = lowerName.length;
  while (endIndex > 0) {
    const lastChar = lowerName[endIndex - 1] as string;
    if (lastChar !== "/" && lastChar !== "\\" && lastChar !== "." && lastChar.trim() !== "") break;
    endIndex--;
  }
  const normalized = lowerName.slice(0, endIndex);
  for (const extension of NESTED_ARCHIVE_EXTENSIONS) {
    if (normalized.endsWith(extension)) return true;
  }
  return false;
}

/**
 * Apply the path-traversal and nested-archive policies to one entry name.
 *
 * @param rawName - Raw name bytes as stored in the archive.
 * @param entryName - UTF-8 decoded name.
 * @param zipPolicy - Resolved ZIP policy.
 * @returns A rejection result if the name violates policy, otherwise `undefined`.
 */
function checkEntryName(
  rawName: Uint8Array,
  entryName: string,
  zipPolicy: ZipPolicy,
): ZipRejection | undefined {
  if (zipPolicy.blockPathTraversal && hasPathTraversal(rawName, entryName)) {
    return {
      ok: false,
      code: "ZIP_PATH_TRAVERSAL",
      message: `ZIP entry contains unsafe path: ${entryName}`,
      details: { entry: entryName },
    };
  }
  if (zipPolicy.blockNestedArchives && isNestedArchiveName(entryName)) {
    return {
      ok: false,
      code: "ZIP_NESTED_ARCHIVE",
      message: `ZIP archive contains nested archive entry: ${entryName}`,
      details: { entry: entryName },
    };
  }
  return undefined;
}

/**
 * Walk an extra-field block, rejecting ZIP64 records and policy-checking every
 * Info-ZIP Unicode Path (`0x7075`) name, which extractors may prefer over the header name.
 *
 * @param bytes - Complete ZIP archive byte buffer.
 * @param view - Bounds-scoped `DataView` over `bytes`.
 * @param blockOffset - Offset of the first extra-field record.
 * @param blockLength - Total byte length of the extra-field block.
 * @param zipPolicy - Resolved ZIP policy.
 * @returns A rejection result if a Unicode Path name violates policy, otherwise `undefined`.
 * @throws {MalformedError} If a record is truncated, malformed, or carries ZIP64 information.
 */
function checkExtraFields(
  bytes: Uint8Array,
  view: DataView,
  blockOffset: number,
  blockLength: number,
  zipPolicy: ZipPolicy,
): ZipRejection | undefined {
  const blockEnd = blockOffset + blockLength;
  ensureBounds(bytes.byteLength, blockOffset, blockLength, "ZIP extra field block");
  const loop = new LoopGuard(MAX_EXTRA_FIELD_RECORDS, "ZIP extra field");
  let offset = blockOffset;
  while (offset < blockEnd) {
    ensureBounds(blockEnd, offset, EXTRA_FIELD_HEADER_SIZE, "ZIP extra field header");
    const headerId = readUint16LE(view, offset);
    const dataSize = readUint16LE(view, offset + EXTRA_FIELD_SIZE_OFFSET);
    const dataOffset = offset + EXTRA_FIELD_HEADER_SIZE;
    ensureBounds(blockEnd, dataOffset, dataSize, "ZIP extra field");

    if (headerId === EXTRA_ZIP64_HEADER_ID) {
      throw new MalformedError("Unsupported ZIP64 extended information extra field", { offset });
    }
    if (headerId === EXTRA_UNICODE_PATH_HEADER_ID) {
      if (dataSize < UNICODE_PATH_PREFIX_SIZE) {
        throw new MalformedError("Truncated Info-ZIP Unicode Path extra field", { offset });
      }
      const rawPath = bytes.subarray(dataOffset + UNICODE_PATH_PREFIX_SIZE, dataOffset + dataSize);
      const rejection = checkEntryName(rawPath, utf8NonFatal.decode(rawPath), zipPolicy);
      if (rejection !== undefined) return rejection;
    }

    const nextOffset = dataOffset + dataSize;
    loop.step(offset, nextOffset);
    offset = nextOffset;
  }
  return undefined;
}

/**
 * Check whether Central Directory attributes mark an entry as a Unix symbolic link,
 * which extractors materialize as a link that later entries can write through (Zip Slip).
 *
 * The host byte of `versionMadeBy` is deliberately ignored: extract-zip and decompress read
 * the mode bits for every host, and Info-ZIP and Go honour them for several non-Unix hosts.
 * Archives from DOS/Windows tools leave the high 16 bits at 0, so they are not affected.
 *
 * @param externalAttributes - `externalFileAttributes` field of the Central Directory entry.
 * @returns `true` if the entry's Unix mode is a symbolic link.
 */
function isUnixSymlink(externalAttributes: number): boolean {
  return ((externalAttributes >>> UNIX_MODE_SHIFT) & UNIX_FILE_TYPE_MASK) === UNIX_SYMLINK_TYPE;
}

/**
 * Parse one entry's Local File Header, verify it agrees with its Central Directory
 * record, and compute the byte range the entry occupies.
 *
 * @param bytes - Complete ZIP archive byte buffer.
 * @param view - Bounds-scoped `DataView` over `bytes`.
 * @param entry - Central Directory record of the entry.
 * @param centralDirectoryOffset - Offset where the Central Directory starts (exclusive data bound).
 * @param zipPolicy - Resolved ZIP policy.
 * @returns The entry's extent, or a rejection result if an LFH Unicode Path violates policy.
 * @throws {MalformedError} If the LFH is missing, out of bounds, or inconsistent with the Central Directory.
 */
function readLocalEntryExtent(
  bytes: Uint8Array,
  view: DataView,
  entry: CentralDirectoryEntry,
  centralDirectoryOffset: number,
  zipPolicy: ZipPolicy,
): EntryExtent | ZipRejection {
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

  const usesDataDescriptor = (entry.flags & FLAG_DATA_DESCRIPTOR) !== 0;
  const sizesConsistent = usesDataDescriptor
    ? (localCompressedSize === 0 || localCompressedSize === entry.compressedSize) &&
      (localUncompressedSize === 0 || localUncompressedSize === entry.uncompressedSize)
    : localCompressedSize === entry.compressedSize &&
      localUncompressedSize === entry.uncompressedSize;
  if (!sizesConsistent) {
    throw new MalformedError("ZIP local header sizes do not match central directory", errorDetails);
  }

  const extraOffset = nameOffset + localNameLength;
  ensureBounds(centralDirectoryOffset, extraOffset, localExtraLength, "ZIP local extra field");
  const extraRejection = checkExtraFields(bytes, view, extraOffset, localExtraLength, zipPolicy);
  if (extraRejection !== undefined) return extraRejection;

  const dataOffset = extraOffset + localExtraLength;
  ensureBounds(centralDirectoryOffset, dataOffset, entry.compressedSize, "ZIP entry data");
  let entryEnd = dataOffset + entry.compressedSize;
  if (usesDataDescriptor) {
    const descriptorSize = matchBytes(bytes, entryEnd, DATA_DESCRIPTOR_SIGNATURE_BYTES)
      ? DATA_DESCRIPTOR_SIGNED_SIZE
      : DATA_DESCRIPTOR_SIZE;
    ensureBounds(centralDirectoryOffset, entryEnd, descriptorSize, "ZIP data descriptor");
    entryEnd += descriptorSize;
  }
  return { start: headerOffset, end: entryEnd, entryName: entry.entryName };
}

/**
 * Verify every entry's Local File Header, reject overlapping entry data, and reject
 * unreferenced Local File Headers hidden in the gaps between referenced entries.
 *
 * @param bytes - Complete ZIP archive byte buffer.
 * @param view - Bounds-scoped `DataView` over `bytes`.
 * @param entries - Central Directory records.
 * @param centralDirectoryOffset - Offset where the Central Directory starts.
 * @param zipPolicy - Resolved ZIP policy.
 * @returns A rejection result (`ZIP_BOMB_RATIO` for overlaps, or a name-policy code), otherwise `undefined`.
 * @throws {MalformedError} If any LFH is inconsistent or an orphan LFH is present.
 */
function checkLocalEntries(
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
      {
        offset: orphanOffset,
      },
    );
  }
}

/**
 * Inspect a ZIP archive strictly through its EOCD, Central Directory and Local File
 * Header metadata without decompressing entries.
 *
 * Enforces entry count caps, total uncompressed byte limits, per-entry, aggregate and
 * whole-archive compression ratio limits, path-traversal and symlink blocking (including
 * Info-ZIP Unicode Path names), encryption blocking, nested-archive blocking, CD/LFH
 * consistency, and non-overlapping entry data.
 *
 * @param bytes - Untrusted ZIP archive bytes.
 * @param policy - Resolved guard policy containing ZIP limits and security toggles.
 * @returns An accepted result with `{ zipEntries, zipUncompressedBytes }` or a structured rejection result.
 * @throws {MalformedError} If the EOCD, Central Directory, Local File Headers, or extra fields are invalid/unsupported.
 */
export function inspectZip(bytes: Uint8Array, policy: ResolvedPolicy): InspectorResult {
  const view = createSafeDataView(bytes);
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

  // Reject unsupported ZIP64 sentinel values (fail closed).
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

  // The Central Directory must end exactly at the EOCD: no room for a hidden ZIP64
  // EOCD record / locator or a second directory between them.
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
    const entriesSeen = entries.length + 1;
    if (entriesSeen > zipPolicy.maxEntries) {
      return {
        ok: false,
        code: "ZIP_TOO_MANY_ENTRIES",
        message: `ZIP archive exceeds maximum of ${zipPolicy.maxEntries} entries`,
        details: { entries: entriesSeen, maxEntries: zipPolicy.maxEntries },
      };
    }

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
    if (nameLength === 0) {
      throw new MalformedError("ZIP entry has an empty filename", { offset });
    }

    const entryRecordSize = CD_HEADER_SIZE + nameLength + extraLength + commentLength;
    ensureBounds(centralDirectoryEnd, offset, entryRecordSize, "ZIP central directory entry");

    const isEncrypted =
      (flags & FLAG_ENCRYPTED) !== 0 ||
      (flags & FLAG_STRONG_ENCRYPTED) !== 0 ||
      compressionMethod === METHOD_WINZIP_AES;
    if (zipPolicy.blockEncrypted && isEncrypted) {
      return {
        ok: false,
        code: "ZIP_ENCRYPTED_ENTRY",
        message: "ZIP archive contains an encrypted entry",
        details: { entryIndex: entries.length, flags, method: compressionMethod },
      };
    }

    const nameOffset = offset + CD_HEADER_SIZE;
    const rawName = bytes.subarray(nameOffset, nameOffset + nameLength);
    const entryName = utf8NonFatal.decode(rawName);

    const nameRejection = checkEntryName(rawName, entryName, zipPolicy);
    if (nameRejection !== undefined) return nameRejection;
    const extraRejection = checkExtraFields(
      bytes,
      view,
      nameOffset + nameLength,
      extraLength,
      zipPolicy,
    );
    if (extraRejection !== undefined) return extraRejection;

    if (zipPolicy.blockPathTraversal && isUnixSymlink(externalAttributes)) {
      return {
        ok: false,
        code: "ZIP_PATH_TRAVERSAL",
        message: `ZIP entry is a symbolic link: ${entryName}`,
        details: { entry: entryName, symlink: true },
      };
    }

    totalUncompressedBytes += uncompressedSize;
    totalCompressedBytes += compressedSize;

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

    if (uncompressedSize > 0) {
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
    }

    entries.push({
      entryName,
      rawName,
      flags,
      compressionMethod,
      compressedSize,
      uncompressedSize,
      localHeaderOffset,
    });

    const nextOffset = offset + entryRecordSize;
    loop.step(offset, nextOffset);
    offset = nextOffset;
  }

  if (offset !== centralDirectoryEnd || entries.length !== totalEntries) {
    throw new MalformedError("ZIP central directory entry count does not match EOCD", {
      expected: totalEntries,
      actual: entries.length,
    });
  }

  if (totalUncompressedBytes > RATIO_MIN_UNCOMPRESSED) {
    // Declared compressed sizes are attacker-controlled, so also bound the ratio
    // against the real archive size.
    const declaredRatio =
      totalCompressedBytes === 0
        ? Number.POSITIVE_INFINITY
        : totalUncompressedBytes / totalCompressedBytes;
    const archiveRatio = totalUncompressedBytes / bytes.byteLength;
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
          archiveBytes: bytes.byteLength,
          uncompressedBytes: totalUncompressedBytes,
          ratio: Math.max(declaredRatio, archiveRatio),
          maxCompressionRatio: zipPolicy.maxCompressionRatio,
        },
      };
    }
  }

  const localRejection = checkLocalEntries(bytes, view, entries, centralDirectoryOffset, zipPolicy);
  if (localRejection !== undefined) return localRejection;

  return {
    ok: true,
    meta: {
      zipEntries: totalEntries,
      zipUncompressedBytes: totalUncompressedBytes,
    },
  };
}
