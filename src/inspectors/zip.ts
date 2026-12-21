/**
 * ZIP inspector: raw End-of-Central-Directory (EOCD) + Central Directory walk.
 *
 * Security invariants:
 * - NEVER decompresses any entry.
 * - Fails closed on missing/ambiguous EOCD, out-of-bounds offsets, multi-disk
 *   headers, or ZIP64 sentinels (0xFFFF / 0xFFFFFFFF).
 * - Strictly advances cursor with LoopGuard on every Central Directory entry.
 */

import { LoopGuard, MalformedError, ensureBounds, u16le, u32le, viewOf } from "../bytes.js";
import type { InspectorResult, ResolvedPolicy } from "../types.js";

const EOCD_SIGNATURE = 0x06054b50;
const CD_SIGNATURE = 0x02014b50;
const LOCAL_SIGNATURE = 0x04034b50;

const EOCD_MIN_SIZE = 22;
const MAX_COMMENT_LENGTH = 0xffff;
const MAX_EOCD_WINDOW = EOCD_MIN_SIZE + MAX_COMMENT_LENGTH; // 65557
const CD_HEADER_SIZE = 46;
const LOCAL_HEADER_SIZE = 30;
const RATIO_MIN_UNCOMPRESSED = 4096; // 4 KiB threshold from SPEC §6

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

function isAsciiAlpha(code: number): boolean {
  return (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a);
}

/**
 * Scan backward within the last `min(size, 65557)` bytes for an EOCD record
 * whose declared comment length ends at EOF.
 */
function findEocdOffset(bytes: Uint8Array, view: DataView): number {
  const size = bytes.byteLength;
  if (size < EOCD_MIN_SIZE) {
    throw new MalformedError("ZIP archive is smaller than minimum EOCD size", { size });
  }
  const minOffset = Math.max(0, size - MAX_EOCD_WINDOW);
  for (let pos = size - EOCD_MIN_SIZE; pos >= minOffset; pos--) {
    if (
      bytes[pos] === 0x50 &&
      bytes[pos + 1] === 0x4b &&
      bytes[pos + 2] === 0x05 &&
      bytes[pos + 3] === 0x06
    ) {
      const commentLength = u16le(view, pos + 20);
      if (pos + EOCD_MIN_SIZE + commentLength === size) {
        return pos;
      }
    }
  }
  throw new MalformedError("Missing or corrupt ZIP End-of-Central-Directory record");
}

function hasPathTraversal(rawName: Uint8Array, decodedName: string): boolean {
  for (let i = 0; i < rawName.length; i++) {
    if (rawName[i] === 0x00) return true;
  }
  if (decodedName.includes("\0")) return true;
  if (decodedName.startsWith("/") || decodedName.startsWith("\\")) return true;
  // Windows drive letter (e.g. "C:foo", "C:/foo", "C:\foo")
  if (decodedName.length >= 2 && isAsciiAlpha(decodedName.charCodeAt(0)) && decodedName.charCodeAt(1) === 0x3a) {
    return true;
  }
  // Check every `/`- or `\`-delimited segment for `..`
  let segStart = 0;
  for (let i = 0; i <= decodedName.length; i++) {
    const ch = i < decodedName.length ? decodedName.charCodeAt(i) : 0x2f;
    if (ch === 0x2f /* / */ || ch === 0x5c /* \ */) {
      if (i - segStart === 2 && decodedName.charCodeAt(segStart) === 0x2e && decodedName.charCodeAt(segStart + 1) === 0x2e) {
        return true;
      }
      segStart = i + 1;
    }
  }
  return false;
}

function isNestedArchiveName(decodedName: string): boolean {
  let normalized = decodedName.toLowerCase();
  while (normalized.endsWith("/") || normalized.endsWith("\\")) {
    normalized = normalized.slice(0, -1);
  }
  for (const ext of NESTED_ARCHIVE_EXTENSIONS) {
    if (normalized.endsWith(ext)) return true;
  }
  return false;
}

export function inspectZip(bytes: Uint8Array, policy: ResolvedPolicy): InspectorResult {
  const view = viewOf(bytes);
  const eocdOffset = findEocdOffset(bytes, view);

  if (u32le(view, eocdOffset) !== EOCD_SIGNATURE) {
    throw new MalformedError("Invalid ZIP EOCD signature");
  }

  const diskNumber = u16le(view, eocdOffset + 4);
  const cdDisk = u16le(view, eocdOffset + 6);
  const diskEntries = u16le(view, eocdOffset + 8);
  const totalEntries = u16le(view, eocdOffset + 10);
  const cdSize = u32le(view, eocdOffset + 12);
  const cdOffset = u32le(view, eocdOffset + 16);

  // Reject unsupported ZIP64 sentinel values (fail closed per SPEC §6).
  if (
    diskNumber === 0xffff ||
    cdDisk === 0xffff ||
    diskEntries === 0xffff ||
    totalEntries === 0xffff ||
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff
  ) {
    throw new MalformedError("Unsupported ZIP64 archive sentinel in EOCD");
  }

  if (diskNumber !== 0 || cdDisk !== 0 || diskEntries !== totalEntries) {
    throw new MalformedError("Multi-disk or inconsistent ZIP EOCD header", {
      diskNumber,
      cdDisk,
      diskEntries,
      totalEntries,
    });
  }

  // Central directory must reside completely before EOCD.
  ensureBounds(eocdOffset, cdOffset, cdSize, "ZIP central directory");
  if (totalEntries === 0 && cdSize !== 0) {
    throw new MalformedError("Non-empty ZIP central directory for zero entries", { cdSize });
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

  const cdEnd = cdOffset + cdSize;
  const loop = new LoopGuard(zipPolicy.maxEntries + 1, "ZIP central directory entry");
  let offset = cdOffset;
  let entriesSeen = 0;
  let totalUncompressed = 0;
  let totalCompressed = 0;

  while (offset < cdEnd) {
    entriesSeen++;
    if (entriesSeen > zipPolicy.maxEntries) {
      return {
        ok: false,
        code: "ZIP_TOO_MANY_ENTRIES",
        message: `ZIP archive exceeds maximum of ${zipPolicy.maxEntries} entries`,
        details: { entries: entriesSeen, maxEntries: zipPolicy.maxEntries },
      };
    }

    ensureBounds(cdEnd, offset, CD_HEADER_SIZE, "ZIP central directory entry header");
    if (u32le(view, offset) !== CD_SIGNATURE) {
      throw new MalformedError("Invalid ZIP central directory entry signature", { offset });
    }

    const flags = u16le(view, offset + 8);
    const method = u16le(view, offset + 10);
    const compressedSize = u32le(view, offset + 20);
    const uncompressedSize = u32le(view, offset + 24);
    const nameLen = u16le(view, offset + 28);
    const extraLen = u16le(view, offset + 30);
    const commentLen = u16le(view, offset + 32);
    const diskStart = u16le(view, offset + 34);
    const localHeaderOffset = u32le(view, offset + 42);

    if (
      compressedSize === 0xffffffff ||
      uncompressedSize === 0xffffffff ||
      localHeaderOffset === 0xffffffff ||
      diskStart === 0xffff
    ) {
      throw new MalformedError("Unsupported ZIP64 sentinel in central directory entry", { offset });
    }
    if (diskStart !== 0) {
      throw new MalformedError("Multi-disk ZIP entry is not supported", { offset, diskStart });
    }
    if (nameLen === 0) {
      throw new MalformedError("ZIP entry has an empty filename", { offset });
    }

    const entryRecordSize = CD_HEADER_SIZE + nameLen + extraLen + commentLen;
    ensureBounds(cdEnd, offset, entryRecordSize, "ZIP central directory entry");

    // Verify the referenced local file header lies within [0, cdOffset) and has a valid signature.
    ensureBounds(cdOffset, localHeaderOffset, LOCAL_HEADER_SIZE, "ZIP local file header");
    if (u32le(view, localHeaderOffset) !== LOCAL_SIGNATURE) {
      throw new MalformedError("Invalid ZIP local file header signature", { localHeaderOffset });
    }

    // Encryption check: bit 0 (encrypted), bit 6 (strong encryption), or method 99 (WinZip AE-x).
    if (zipPolicy.blockEncrypted && ((flags & 0x01) !== 0 || (flags & 0x40) !== 0 || method === 99)) {
      return {
        ok: false,
        code: "ZIP_ENCRYPTED_ENTRY",
        message: "ZIP archive contains an encrypted entry",
        details: { entryIndex: entriesSeen - 1, flags, method },
      };
    }

    const rawName = bytes.subarray(offset + CD_HEADER_SIZE, offset + CD_HEADER_SIZE + nameLen);
    const entryName = utf8NonFatal.decode(rawName);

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

    totalUncompressed += uncompressedSize;
    totalCompressed += compressedSize;

    if (totalUncompressed > zipPolicy.maxUncompressedBytes) {
      return {
        ok: false,
        code: "ZIP_UNCOMPRESSED_TOO_LARGE",
        message: `ZIP uncompressed size (${totalUncompressed} bytes) exceeds maximum of ${zipPolicy.maxUncompressedBytes} bytes`,
        details: {
          uncompressedBytes: totalUncompressed,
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
          message: `ZIP entry "${entryName}" compression ratio (${entryRatio.toFixed(1)}) exceeds maximum of ${zipPolicy.maxCompressionRatio}`,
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

    const next = offset + entryRecordSize;
    loop.step(offset, next);
    offset = next;
  }

  if (offset !== cdEnd || entriesSeen !== totalEntries) {
    throw new MalformedError("ZIP central directory entry count does not match EOCD", {
      expected: totalEntries,
      actual: entriesSeen,
    });
  }

  if (totalUncompressed > RATIO_MIN_UNCOMPRESSED) {
    if (totalCompressed === 0 || totalUncompressed / totalCompressed > zipPolicy.maxCompressionRatio) {
      const ratio = totalCompressed === 0 ? Number.POSITIVE_INFINITY : totalUncompressed / totalCompressed;
      return {
        ok: false,
        code: "ZIP_BOMB_RATIO",
        message: `ZIP aggregate compression ratio exceeds maximum of ${zipPolicy.maxCompressionRatio}`,
        details: {
          compressedBytes: totalCompressed,
          uncompressedBytes: totalUncompressed,
          ratio,
          maxCompressionRatio: zipPolicy.maxCompressionRatio,
        },
      };
    }
  }

  return {
    ok: true,
    meta: {
      zipEntries: totalEntries,
      zipUncompressedBytes: totalUncompressed,
    },
  };
}
