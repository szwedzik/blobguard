/**
 * PDF inspector: `%PDF-` header + `%%EOF` trailer validation, plus a linear,
 * hex-escape-aware (`/J#61vaScript`) active PDF name token scanner.
 *
 * Security invariants:
 * - Zero regexes on untrusted file content.
 * - Strictly advances the byte cursor on every iteration.
 * - Fails closed on missing header/version or missing `%%EOF`.
 *
 * Limitation: the scan reads raw bytes only. It does not decompress streams, so
 * names stored inside compressed PDF 1.5+ object streams (`/ObjStm`) are not seen.
 * `/Encrypt` is rejected because encryption hides every token from this scan.
 */

import { MalformedError, encodeAscii, lastIndexOfBytes } from "../bytes.js";
import { findPdfHeader } from "../sniff.js";
import type { InspectorResult, ResolvedPolicy } from "../types.js";

const PDF_EOF_MARKER = encodeAscii("%%EOF");
/** Trailing byte window searched for the `%%EOF` trailer marker (2 KiB). */
const PDF_EOF_WINDOW = 2048;
/** Longest dangerous PDF name is 13 chars ("EmbeddedFiles"); cap decoded buffer tightly. */
const MAX_DECODED_NAME_LEN = 32;

/** Length and offsets of the `%PDF-X.Y` version header. */
const PDF_VERSION_HEADER_LENGTH = 8;
const PDF_VERSION_MAJOR_OFFSET = 5;
const PDF_VERSION_DOT_OFFSET = 6;
const PDF_VERSION_MINOR_OFFSET = 7;

/** PDF whitespace byte values defined by ISO 32000-1 §7.2.2. */
const BYTE_NUL = 0x00;
const BYTE_TAB = 0x09;
const BYTE_LF = 0x0a;
const BYTE_FF = 0x0c;
const BYTE_CR = 0x0d;
const BYTE_SPACE = 0x20;

/** PDF delimiter and name-token byte values defined by ISO 32000-1 §7.2.2. */
const BYTE_HASH = 0x23;
const BYTE_PERCENT = 0x25;
const BYTE_LPAREN = 0x28;
const BYTE_RPAREN = 0x29;
const BYTE_DOT = 0x2e;
const BYTE_SLASH = 0x2f;
const BYTE_DIGIT_0 = 0x30;
const BYTE_DIGIT_9 = 0x39;
const BYTE_LESS_THAN = 0x3c;
const BYTE_GREATER_THAN = 0x3e;
const BYTE_UPPER_A = 0x41;
const BYTE_UPPER_F = 0x46;
const BYTE_LEFT_BRACKET = 0x5b;
const BYTE_RIGHT_BRACKET = 0x5d;
const BYTE_LOWER_A = 0x61;
const BYTE_LOWER_F = 0x66;
const BYTE_LEFT_BRACE = 0x7b;
const BYTE_RIGHT_BRACE = 0x7d;

/** Hexadecimal escape decoding constants for `#XX` inside PDF name tokens. */
const HEX_HIGH_NIBBLE_SHIFT = 4;
const HEX_LETTER_OFFSET = 10;
const PDF_HEX_ESCAPE_LENGTH = 3; // "#XX"
const PDF_HEX_SECOND_NIBBLE_OFFSET = 2;
const INVALID_HEX_NIBBLE = -1;

const DANGEROUS_PDF_NAMES: ReadonlySet<string> = new Set([
  "JavaScript",
  "JS",
  "OpenAction",
  "AA",
  "Launch",
  "EmbeddedFile",
  "EmbeddedFiles",
  "EF",
  "RichMedia",
  "XFA",
  "SubmitForm",
  "GoToR",
  "GoToE",
  "ImportData",
  "Rendition",
  "Sound",
  "Movie",
  "Named",
  // Encrypted (even empty-password) PDFs hide every other token from this raw scan.
  "Encrypt",
]);

/**
 * Check whether `byte` is a PDF whitespace character per ISO 32000-1 §7.2.2.
 *
 * @param byte - Byte value to test.
 * @returns `true` for NUL, HT, LF, FF, CR, or SP.
 */
function isPdfWhitespace(byte: number): boolean {
  return (
    byte === BYTE_NUL ||
    byte === BYTE_TAB ||
    byte === BYTE_LF ||
    byte === BYTE_FF ||
    byte === BYTE_CR ||
    byte === BYTE_SPACE
  );
}

/**
 * Check whether `byte` is a PDF delimiter character per ISO 32000-1 §7.2.2.
 *
 * @param byte - Byte value to test.
 * @returns `true` for `(`, `)`, `<`, `>`, `[`, `]`, `{`, `}`, `/`, or `%`.
 */
function isPdfDelimiter(byte: number): boolean {
  return (
    byte === BYTE_LPAREN ||
    byte === BYTE_RPAREN ||
    byte === BYTE_LESS_THAN ||
    byte === BYTE_GREATER_THAN ||
    byte === BYTE_LEFT_BRACKET ||
    byte === BYTE_RIGHT_BRACKET ||
    byte === BYTE_LEFT_BRACE ||
    byte === BYTE_RIGHT_BRACE ||
    byte === BYTE_SLASH ||
    byte === BYTE_PERCENT
  );
}

/**
 * Convert an ASCII hexadecimal digit byte into its numeric nibble value (`0`–`15`).
 *
 * @param byte - Candidate ASCII hex digit byte.
 * @returns The numeric value (`0`–`15`), or `-1` if `byte` is not a hex digit.
 */
function parseHexNibble(byte: number): number {
  if (byte >= BYTE_DIGIT_0 && byte <= BYTE_DIGIT_9) return byte - BYTE_DIGIT_0;
  if (byte >= BYTE_UPPER_A && byte <= BYTE_UPPER_F) return byte - BYTE_UPPER_A + HEX_LETTER_OFFSET;
  if (byte >= BYTE_LOWER_A && byte <= BYTE_LOWER_F) return byte - BYTE_LOWER_A + HEX_LETTER_OFFSET;
  return INVALID_HEX_NIBBLE;
}

/**
 * Validate a PDF file's `%PDF-X.Y` header, trailing `%%EOF` marker, and active name tokens.
 *
 * Decodes `#XX` hex escapes within PDF name tokens (for example `/J#61vaScript` → `/JavaScript`)
 * in a single linear pass with zero backtracking regexes.
 *
 * @param bytes - Untrusted PDF file bytes.
 * @param policy - Resolved guard policy controlling `pdf.rejectActiveContent`.
 * @returns `{ ok: true, meta: {} }` when valid and clean, or a `PDF_ACTIVE_CONTENT` rejection.
 * @throws {MalformedError} If the `%PDF-` header, version digits, or `%%EOF` trailer are missing/invalid.
 */
export function inspectPdf(bytes: Uint8Array, policy: ResolvedPolicy): InspectorResult {
  const size = bytes.byteLength;
  const headerOffset = findPdfHeader(bytes);
  if (headerOffset < 0) {
    throw new MalformedError("Missing %PDF- header within first 1024 bytes");
  }

  // Require `%PDF-X.Y` version header (8 bytes total, e.g. `%PDF-1.4`).
  if (headerOffset + PDF_VERSION_HEADER_LENGTH > size) {
    throw new MalformedError("Truncated %PDF- version header");
  }
  const majorVersionByte = bytes[headerOffset + PDF_VERSION_MAJOR_OFFSET] as number;
  const dotByte = bytes[headerOffset + PDF_VERSION_DOT_OFFSET] as number;
  const minorVersionByte = bytes[headerOffset + PDF_VERSION_MINOR_OFFSET] as number;
  if (
    majorVersionByte < BYTE_DIGIT_0 ||
    majorVersionByte > BYTE_DIGIT_9 ||
    dotByte !== BYTE_DOT ||
    minorVersionByte < BYTE_DIGIT_0 ||
    minorVersionByte > BYTE_DIGIT_9
  ) {
    throw new MalformedError("Invalid %PDF- version header");
  }

  // Verify `%%EOF` near the end of the file (within the trailing 2 KiB window, after the header).
  const minEofStart = Math.max(headerOffset + PDF_VERSION_HEADER_LENGTH, size - PDF_EOF_WINDOW);
  const eofOffset = lastIndexOfBytes(
    bytes,
    PDF_EOF_MARKER,
    size - PDF_EOF_MARKER.length,
    minEofStart,
  );
  if (eofOffset < 0) {
    throw new MalformedError("Missing %%EOF trailer marker near end of PDF");
  }

  if (policy.pdf.rejectActiveContent) {
    let byteIndex = headerOffset + PDF_VERSION_HEADER_LENGTH;
    while (byteIndex < size) {
      if (bytes[byteIndex] !== BYTE_SLASH) {
        byteIndex++;
        continue;
      }

      const tokenOffset = byteIndex;
      let tokenEndIndex = byteIndex + 1;
      let decodedName = "";
      let exceedsMaxNameLength = false;

      while (tokenEndIndex < size) {
        const byte = bytes[tokenEndIndex] as number;
        if (isPdfWhitespace(byte) || isPdfDelimiter(byte)) break;

        if (!exceedsMaxNameLength) {
          if (byte === BYTE_HASH && tokenEndIndex + PDF_HEX_SECOND_NIBBLE_OFFSET < size) {
            const highNibble = parseHexNibble(bytes[tokenEndIndex + 1] as number);
            const lowNibble = parseHexNibble(
              bytes[tokenEndIndex + PDF_HEX_SECOND_NIBBLE_OFFSET] as number,
            );
            if (highNibble >= 0 && lowNibble >= 0) {
              decodedName += String.fromCharCode((highNibble << HEX_HIGH_NIBBLE_SHIFT) | lowNibble);
              tokenEndIndex += PDF_HEX_ESCAPE_LENGTH;
            } else {
              decodedName += "#";
              tokenEndIndex += 1;
            }
          } else {
            decodedName += String.fromCharCode(byte);
            tokenEndIndex += 1;
          }
          if (decodedName.length > MAX_DECODED_NAME_LEN) {
            exceedsMaxNameLength = true;
          }
        } else {
          tokenEndIndex += 1;
        }
      }

      if (!exceedsMaxNameLength && DANGEROUS_PDF_NAMES.has(decodedName)) {
        return {
          ok: false,
          code: "PDF_ACTIVE_CONTENT",
          message: `PDF contains active content token /${decodedName}`,
          details: { token: `/${decodedName}`, offset: tokenOffset },
        };
      }

      // `tokenEndIndex` is guaranteed >= `byteIndex + 1`; if it points at `/`, the next iteration scans it.
      byteIndex = tokenEndIndex;
    }
  }

  return { ok: true, meta: {} };
}
