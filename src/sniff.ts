/**
 * Magic-byte sniffing. Detects one of the 7 supported types strictly from
 * content; never consults filenames or declared MIME types.
 *
 * Runtime-agnostic, linear-time, no regexes.
 */

import { ascii, indexOfBytes, matchAscii, matchAsciiCI, matchBytes } from "./bytes.js";
import type { AllowedMime } from "./types.js";

const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] as const;
const JPEG_SOI = [0xff, 0xd8, 0xff] as const;
const ZIP_LOCAL = [0x50, 0x4b, 0x03, 0x04] as const;
const ZIP_EOCD = [0x50, 0x4b, 0x05, 0x06] as const;
const UTF8_BOM = [0xef, 0xbb, 0xbf] as const;

const PDF_MAGIC = ascii("%PDF-");
const PI_END = ascii("?>");
const COMMENT_END = ascii("-->");

/** `%PDF-` must START within the first 1024 bytes. */
export const PDF_HEADER_WINDOW = 1024;

/** Maximum prolog items (XML decl, PIs, comments, doctype) before the SVG root. */
const MAX_SVG_PROLOG_ITEMS = 256;

/** Offset of `%PDF-` if it starts within the first 1024 bytes, else -1. */
export function findPdfHeader(bytes: Uint8Array): number {
  const to = Math.min(bytes.length, PDF_HEADER_WINDOW - 1 + PDF_MAGIC.length);
  return indexOfBytes(bytes, PDF_MAGIC, 0, to);
}

export function sniff(bytes: Uint8Array): AllowedMime | undefined {
  if (matchBytes(bytes, 0, PNG_SIGNATURE)) return "image/png";
  if (matchBytes(bytes, 0, JPEG_SOI)) return "image/jpeg";
  if (matchAscii(bytes, 0, "GIF87a") || matchAscii(bytes, 0, "GIF89a")) return "image/gif";
  if (matchAscii(bytes, 0, "RIFF") && matchAscii(bytes, 8, "WEBP")) return "image/webp";
  if (matchBytes(bytes, 0, ZIP_LOCAL) || matchBytes(bytes, 0, ZIP_EOCD)) return "application/zip";
  // PDF at offset 0 wins; otherwise prefer SVG so that an SVG smuggling a
  // `%PDF-` marker in a comment is still subjected to SVG active-content checks.
  if (matchBytes(bytes, 0, PDF_MAGIC)) return "application/pdf";
  if (looksLikeSvg(bytes)) return "image/svg+xml";
  if (findPdfHeader(bytes) >= 0) return "application/pdf";
  return undefined;
}

function isXmlWhitespace(b: number | undefined): boolean {
  return b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d;
}

function skipWhitespace(bytes: Uint8Array, i: number): number {
  while (i < bytes.length && isXmlWhitespace(bytes[i])) i++;
  return i;
}

/**
 * Skip a `<!DOCTYPE ...>` declaration starting at `start`, honouring quoted
 * strings and an internal subset `[...]`. Returns the index just past `>` or -1.
 */
function skipDoctype(bytes: Uint8Array, start: number): number {
  let i = start + 9; // "<!DOCTYPE".length
  let depth = 0;
  let quote = 0;
  for (; i < bytes.length; i++) {
    const b = bytes[i] as number;
    if (quote !== 0) {
      if (b === quote) quote = 0;
    } else if (b === 0x22 || b === 0x27) {
      quote = b;
    } else if (b === 0x5b) {
      depth++;
    } else if (b === 0x5d) {
      if (depth > 0) depth--;
    } else if (b === 0x3e && depth === 0) {
      return i + 1;
    }
  }
  return -1;
}

/**
 * True if the bytes look like an SVG document: optional UTF-8 BOM, whitespace,
 * XML declaration / processing instructions, comments and a DOCTYPE, followed
 * by a root element named `svg` (ASCII case-insensitive).
 *
 * Full UTF-8 validation happens in the SVG inspector (→ MALFORMED_FILE).
 */
export function looksLikeSvg(bytes: Uint8Array): boolean {
  let i = matchBytes(bytes, 0, UTF8_BOM) ? UTF8_BOM.length : 0;

  for (let items = 0; items < MAX_SVG_PROLOG_ITEMS; items++) {
    i = skipWhitespace(bytes, i);
    if (i >= bytes.length || bytes[i] !== 0x3c /* < */) return false;

    let next: number;
    if (matchAscii(bytes, i, "<?")) {
      const end = indexOfBytes(bytes, PI_END, i + 2);
      next = end < 0 ? -1 : end + PI_END.length;
    } else if (matchAscii(bytes, i, "<!--")) {
      const end = indexOfBytes(bytes, COMMENT_END, i + 4);
      next = end < 0 ? -1 : end + COMMENT_END.length;
    } else if (matchAsciiCI(bytes, i, "<!doctype")) {
      next = skipDoctype(bytes, i);
    } else {
      if (!matchAsciiCI(bytes, i, "<svg")) return false;
      const after = bytes[i + 4];
      return isXmlWhitespace(after) || after === 0x3e /* > */ || after === 0x2f; /* / */
    }

    if (next <= i) return false; // unterminated construct (or no progress) → not SVG
    i = next;
  }
  return false;
}
