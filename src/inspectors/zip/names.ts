/**
 * ZIP entry name, extra-field (`0x0001` ZIP64, `0x7075` Unicode Path), and symlink checks.
 *
 * Security invariants:
 * - Zero regexes on untrusted input.
 * - Rejects ZIP64 extra fields outright (fail closed).
 * - Checks Unix symlink mode bits regardless of declared host system.
 */

import { LoopGuard, MalformedError, ensureBounds, readUint16LE } from "../../bytes.js";
import type { InspectorResult, ResolvedPolicy } from "../../types.js";

/** Resolved ZIP policy subset. */
export type ZipPolicy = ResolvedPolicy["zip"];
/** Failed inspector result returned by ZIP policy checks. */
export type ZipRejection = Extract<InspectorResult, { ok: false }>;

/** Central Directory fields that must be cross-checked against the Local File Header. */
export interface CentralDirectoryEntry {
  readonly entryName: string;
  readonly rawName: Uint8Array;
  readonly flags: number;
  readonly compressionMethod: number;
  readonly compressedSize: number;
  readonly uncompressedSize: number;
  readonly localHeaderOffset: number;
}

/** General-purpose bit flag for traditional PKWARE encryption (bit 0). */
export const FLAG_ENCRYPTED = 0x0001;
/** General-purpose bit flag for sizes/CRC deferred to a trailing Data Descriptor (bit 3). */
export const FLAG_DATA_DESCRIPTOR = 0x0008;
/** General-purpose bit flag for strong encryption (bit 6). */
export const FLAG_STRONG_ENCRYPTED = 0x0040;

/** Shared non-fatal UTF-8 decoder for ZIP entry names and Unicode Path fields. */
export const utf8NonFatal = new TextDecoder("utf-8", { fatal: false });

/** Maximum ZIP comment / extra-field block length (`uint16` max). */
const MAX_EXTRA_BLOCK_LENGTH = 0xffff;
/** Extra-field record framing (`headerId` uint16 + `dataSize` uint16). */
const EXTRA_FIELD_HEADER_SIZE = 4;
const EXTRA_FIELD_SIZE_OFFSET = 2;
/** Upper bound on extra-field records in one block: a 65535-byte block of empty records. */
const MAX_EXTRA_FIELD_RECORDS = Math.ceil(MAX_EXTRA_BLOCK_LENGTH / EXTRA_FIELD_HEADER_SIZE);
/** ZIP64 Extended Information extra field (unsupported; fail closed). */
const EXTRA_ZIP64_HEADER_ID = 0x0001;
/** Info-ZIP Unicode Path extra field: `version(1) + nameCrc32(4) + utf8Path`. */
const EXTRA_UNICODE_PATH_HEADER_ID = 0x7075;
const UNICODE_PATH_PREFIX_SIZE = 5;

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
const WINDOWS_DRIVE_PREFIX_MIN_LENGTH = 2;
const PARENT_DIR_SEGMENT_LENGTH = 2;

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
  if (
    decodedName.length >= WINDOWS_DRIVE_PREFIX_MIN_LENGTH &&
    isAsciiAlpha(decodedName.charCodeAt(0)) &&
    decodedName.charCodeAt(1) === CHAR_COLON
  ) {
    return true;
  }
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
 * Strips trailing `/`, `\`, `.`, and whitespace before comparing extensions so
 * tricks such as `inner.zip/` or `bomb.zip.` cannot bypass the check.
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
export function checkEntryName(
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
export function checkExtraFields(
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
 * Check whether Central Directory attributes mark an entry as a Unix symbolic link.
 *
 * The host byte of `versionMadeBy` is deliberately ignored because common extractors
 * honor Unix mode bits regardless of the declared host system.
 *
 * @param externalAttributes - `externalFileAttributes` field of the Central Directory entry.
 * @returns `true` if the entry's Unix mode is a symbolic link.
 */
export function isUnixSymlink(externalAttributes: number): boolean {
  return ((externalAttributes >>> UNIX_MODE_SHIFT) & UNIX_FILE_TYPE_MASK) === UNIX_SYMLINK_TYPE;
}
