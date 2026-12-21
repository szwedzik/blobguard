/**
 * Magic-byte sniffing. Detects one of the 7 supported types strictly from
 * content; never consults filenames or declared MIME types.
 *
 * Runtime-agnostic, linear-time, no regexes.
 */

import {
  encodeAscii,
  indexOfBytes,
  matchAscii,
  matchAsciiCaseInsensitive,
  matchBytes,
} from "./bytes.js";
import type { AllowedMime } from "./types.js";

/** 8-byte PNG file signature (`\x89PNG\r\n\x1a\n`). */
const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] as const;
/** 3-byte JPEG Start-of-Image marker prefix (`FF D8 FF`). */
const JPEG_SOI = [0xff, 0xd8, 0xff] as const;
/** ZIP Local File Header signature (`PK\x03\x04`). */
const ZIP_LOCAL = [0x50, 0x4b, 0x03, 0x04] as const;
/** ZIP End-of-Central-Directory signature (`PK\x05\x06`, empty archives). */
const ZIP_EOCD = [0x50, 0x4b, 0x05, 0x06] as const;
/** 3-byte UTF-8 Byte Order Mark (`EF BB BF`). */
const UTF8_BOM = [0xef, 0xbb, 0xbf] as const;
/** DOS/PE executable magic prefix (`MZ`). */
const PE_EXECUTABLE_MAGIC = [0x4d, 0x5a] as const;
/** ELF binary executable magic prefix (`\x7FELF`). */
const ELF_EXECUTABLE_MAGIC = [0x7f, 0x45, 0x4c, 0x46] as const;
/** POSIX script shebang magic prefix (`#!`). */
const SHEBANG_MAGIC = [0x23, 0x21] as const;

/** Byte offset of the `"WEBP"` FourCC signature inside a RIFF/WebP header. */
const WEBP_FOURCC_OFFSET = 8;
/** Minimum byte offset where `%PDF-` is still valid when scanning the header window. */
const PDF_HEADER_PREFIX_ADJUST = 1;

/** XML whitespace byte values per XML 1.0 §2.3. */
const BYTE_TAB = 0x09;
const BYTE_LF = 0x0a;
const BYTE_CR = 0x0d;
const BYTE_SPACE = 0x20;
/** Structural delimiter byte values scanned in SVG prologs. */
const BYTE_DOUBLE_QUOTE = 0x22;
const BYTE_SINGLE_QUOTE = 0x27;
const BYTE_SLASH = 0x2f;
const BYTE_LESS_THAN = 0x3c;
const BYTE_GREATER_THAN = 0x3e;
const BYTE_LEFT_BRACKET = 0x5b;
const BYTE_RIGHT_BRACKET = 0x5d;

/** Length of `"<?"` opening an XML processing instruction. */
const XML_PI_OPEN_LENGTH = 2;
/** Length of `"<!--"` opening an XML comment. */
const XML_COMMENT_OPEN_LENGTH = 4;
/** Length of `"<!DOCTYPE"` prefix. */
const DOCTYPE_PREFIX_LENGTH = 9;
/** Length of `"<svg"` opening tag prefix. */
const SVG_TAG_PREFIX_LENGTH = 4;

const PDF_MAGIC = encodeAscii("%PDF-");
const PROCESSING_INSTRUCTION_END = encodeAscii("?>");
const COMMENT_END = encodeAscii("-->");

/** Maximum byte offset at which `%PDF-` may start within a file. */
export const PDF_HEADER_WINDOW = 1024;

/** Maximum prolog items (XML decl, PIs, comments, doctype) allowed before the SVG root element. */
const MAX_SVG_PROLOG_ITEMS = 256;

/**
 * Find the starting byte offset of `%PDF-` if it begins within the first {@link PDF_HEADER_WINDOW} bytes.
 *
 * @param bytes - Input byte buffer to scan.
 * @returns The zero-based offset of `%PDF-`, or `-1` if absent from the header window.
 */
export function findPdfHeader(bytes: Uint8Array): number {
  const searchEndOffset = Math.min(
    bytes.length,
    PDF_HEADER_WINDOW - PDF_HEADER_PREFIX_ADJUST + PDF_MAGIC.length,
  );
  return indexOfBytes(bytes, PDF_MAGIC, 0, searchEndOffset);
}

/**
 * Detect one of the supported MIME types strictly from magic bytes and document structure.
 *
 * A `%PDF-` signature at offset `0` takes precedence over SVG. Otherwise SVG is tested before
 * scanning later offsets for `%PDF-`, ensuring an SVG smuggling `%PDF-` inside a comment still
 * undergoes SVG active-content checks.
 *
 * @param bytes - Untrusted file bytes to classify.
 * @returns The detected {@link AllowedMime}, or `undefined` if unrecognized.
 */
export function sniff(bytes: Uint8Array): AllowedMime | undefined {
  if (matchBytes(bytes, 0, PNG_SIGNATURE)) return "image/png";
  if (matchBytes(bytes, 0, JPEG_SOI)) return "image/jpeg";
  if (matchAscii(bytes, 0, "GIF87a") || matchAscii(bytes, 0, "GIF89a")) return "image/gif";
  if (matchAscii(bytes, 0, "RIFF") && matchAscii(bytes, WEBP_FOURCC_OFFSET, "WEBP"))
    return "image/webp";
  if (matchBytes(bytes, 0, ZIP_LOCAL) || matchBytes(bytes, 0, ZIP_EOCD)) return "application/zip";
  if (matchBytes(bytes, 0, PDF_MAGIC)) return "application/pdf";
  if (looksLikeSvg(bytes)) return "image/svg+xml";
  if (findPdfHeader(bytes) >= 0) return "application/pdf";
  return undefined;
}

/**
 * Best-effort diagnostic hint for unrecognized bytes rejected as `UNSUPPORTED_TYPE`.
 *
 * Detects a small set of high-signal executable and script signatures without regexes
 * so logs and error messages can report suspected disguised uploads (for example PHP or
 * HTML renamed to `.png`). Never used to allow files.
 *
 * @param bytes - Untrusted bytes that did not match any supported format signature.
 * @returns A short suspected-type label (`"php"`, `"html"`, `"script"`, `"pe-executable"`,
 *   `"elf-executable"`), or `undefined` when no known signature matches.
 */
export function detectSuspectedType(bytes: Uint8Array): string | undefined {
  if (matchBytes(bytes, 0, PE_EXECUTABLE_MAGIC)) return "pe-executable";
  if (matchBytes(bytes, 0, ELF_EXECUTABLE_MAGIC)) return "elf-executable";
  if (matchBytes(bytes, 0, SHEBANG_MAGIC)) return "script";

  const textStartOffset = skipWhitespace(
    bytes,
    matchBytes(bytes, 0, UTF8_BOM) ? UTF8_BOM.length : 0,
  );
  if (
    matchAsciiCaseInsensitive(bytes, textStartOffset, "<?php") ||
    matchAscii(bytes, textStartOffset, "<?=")
  ) {
    return "php";
  }
  if (
    matchAsciiCaseInsensitive(bytes, textStartOffset, "<!doctype html") ||
    matchAsciiCaseInsensitive(bytes, textStartOffset, "<html") ||
    matchAsciiCaseInsensitive(bytes, textStartOffset, "<script")
  ) {
    return "html";
  }
  return undefined;
}

/**
 * Check whether `byte` is an XML 1.0 whitespace character (`SP`, `HT`, `LF`, `CR`).
 *
 * @param byte - Byte value at the current scanner offset, or `undefined` at EOF.
 * @returns `true` if `byte` is XML whitespace, otherwise `false`.
 */
function isXmlWhitespace(byte: number | undefined): boolean {
  return byte === BYTE_SPACE || byte === BYTE_TAB || byte === BYTE_LF || byte === BYTE_CR;
}

/**
 * Advance past consecutive XML whitespace bytes starting at `offset`.
 *
 * @param bytes - Input byte buffer.
 * @param offset - Starting scan position.
 * @returns The index of the first non-whitespace byte, or `bytes.length`.
 */
function skipWhitespace(bytes: Uint8Array, offset: number): number {
  let cursor = offset;
  while (cursor < bytes.length && isXmlWhitespace(bytes[cursor])) {
    cursor++;
  }
  return cursor;
}

/**
 * Skip a `<!DOCTYPE ...>` declaration starting at `startOffset`, honoring quoted
 * strings and an internal subset `[...]`.
 *
 * @param bytes - Input byte buffer.
 * @param startOffset - Offset of the leading `<` in `<!DOCTYPE`.
 * @returns The index immediately after the closing `>`, or `-1` if unterminated.
 */
function skipDoctype(bytes: Uint8Array, startOffset: number): number {
  let cursor = startOffset + DOCTYPE_PREFIX_LENGTH;
  let bracketDepth = 0;
  let activeQuote = 0;
  for (; cursor < bytes.length; cursor++) {
    const byte = bytes[cursor] as number;
    if (activeQuote !== 0) {
      if (byte === activeQuote) activeQuote = 0;
    } else if (byte === BYTE_DOUBLE_QUOTE || byte === BYTE_SINGLE_QUOTE) {
      activeQuote = byte;
    } else if (byte === BYTE_LEFT_BRACKET) {
      bracketDepth++;
    } else if (byte === BYTE_RIGHT_BRACKET) {
      if (bracketDepth > 0) bracketDepth--;
    } else if (byte === BYTE_GREATER_THAN && bracketDepth === 0) {
      return cursor + 1;
    }
  }
  return -1;
}

/**
 * Check whether `bytes` resemble an SVG document after an optional UTF-8 BOM and XML prolog.
 *
 * Accepts leading whitespace, XML declarations, processing instructions, comments, and a
 * `DOCTYPE` declaration, followed by a root `<svg` element (ASCII case-insensitive).
 * Full UTF-8 validation is deferred to the SVG inspector (which reports `MALFORMED_FILE`).
 *
 * @param bytes - Input byte buffer to examine.
 * @returns `true` if the byte stream starts like an SVG document, otherwise `false`.
 */
export function looksLikeSvg(bytes: Uint8Array): boolean {
  let offset = matchBytes(bytes, 0, UTF8_BOM) ? UTF8_BOM.length : 0;

  for (let prologItemCount = 0; prologItemCount < MAX_SVG_PROLOG_ITEMS; prologItemCount++) {
    offset = skipWhitespace(bytes, offset);
    if (offset >= bytes.length || bytes[offset] !== BYTE_LESS_THAN) return false;

    let nextOffset: number;
    if (matchAscii(bytes, offset, "<?")) {
      const endOffset = indexOfBytes(
        bytes,
        PROCESSING_INSTRUCTION_END,
        offset + XML_PI_OPEN_LENGTH,
      );
      nextOffset = endOffset < 0 ? -1 : endOffset + PROCESSING_INSTRUCTION_END.length;
    } else if (matchAscii(bytes, offset, "<!--")) {
      const endOffset = indexOfBytes(bytes, COMMENT_END, offset + XML_COMMENT_OPEN_LENGTH);
      nextOffset = endOffset < 0 ? -1 : endOffset + COMMENT_END.length;
    } else if (matchAsciiCaseInsensitive(bytes, offset, "<!doctype")) {
      nextOffset = skipDoctype(bytes, offset);
    } else {
      if (!matchAsciiCaseInsensitive(bytes, offset, "<svg")) return false;
      const followingByte = bytes[offset + SVG_TAG_PREFIX_LENGTH];
      return (
        isXmlWhitespace(followingByte) ||
        followingByte === BYTE_GREATER_THAN ||
        followingByte === BYTE_SLASH
      );
    }

    if (nextOffset <= offset) return false;
    offset = nextOffset;
  }
  return false;
}
