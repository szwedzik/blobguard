/**
 * PDF inspector: `%PDF-` header + `%%EOF` trailer validation, plus a linear,
 * hex-escape-aware (`/J#61vaScript`) active PDF name token scanner.
 *
 * Security invariants:
 * - Zero regexes on untrusted file content.
 * - Strictly advances the byte cursor on every iteration.
 * - Fails closed on missing header/version or missing `%%EOF`.
 */

import { MalformedError, ascii, lastIndexOfBytes } from "../bytes.js";
import { findPdfHeader } from "../sniff.js";
import type { InspectorResult, ResolvedPolicy } from "../types.js";

const PDF_EOF_MARKER = ascii("%%EOF");
const PDF_EOF_WINDOW = 2048;
/** Longest dangerous PDF name is 12 chars ("EmbeddedFile"); cap decoded buffer tightly. */
const MAX_DECODED_NAME_LEN = 32;

const DANGEROUS_PDF_NAMES: ReadonlySet<string> = new Set([
  "JavaScript",
  "JS",
  "OpenAction",
  "AA",
  "Launch",
  "EmbeddedFile",
  "RichMedia",
  "XFA",
  "SubmitForm",
  "GoToR",
]);

function isPdfWhitespace(b: number): boolean {
  return b === 0x00 || b === 0x09 || b === 0x0a || b === 0x0c || b === 0x0d || b === 0x20;
}

function isPdfDelimiter(b: number): boolean {
  return (
    b === 0x28 /* ( */ ||
    b === 0x29 /* ) */ ||
    b === 0x3c /* < */ ||
    b === 0x3e /* > */ ||
    b === 0x5b /* [ */ ||
    b === 0x5d /* ] */ ||
    b === 0x7b /* { */ ||
    b === 0x7d /* } */ ||
    b === 0x2f /* / */ ||
    b === 0x25 /* % */
  );
}

function hexVal(b: number): number {
  if (b >= 0x30 && b <= 0x39) return b - 0x30;
  if (b >= 0x41 && b <= 0x46) return b - 0x41 + 10;
  if (b >= 0x61 && b <= 0x66) return b - 0x61 + 10;
  return -1;
}

export function inspectPdf(bytes: Uint8Array, policy: ResolvedPolicy): InspectorResult {
  const size = bytes.byteLength;
  const headerOffset = findPdfHeader(bytes);
  if (headerOffset < 0) {
    throw new MalformedError("Missing %PDF- header within first 1024 bytes");
  }

  // Require `%PDF-X.Y` version header (8 bytes total, e.g. `%PDF-1.4`).
  if (headerOffset + 8 > size) {
    throw new MalformedError("Truncated %PDF- version header");
  }
  const major = bytes[headerOffset + 5] as number;
  const dot = bytes[headerOffset + 6] as number;
  const minor = bytes[headerOffset + 7] as number;
  if (major < 0x30 || major > 0x39 || dot !== 0x2e /* . */ || minor < 0x30 || minor > 0x39) {
    throw new MalformedError("Invalid %PDF- version header");
  }

  // Verify `%%EOF` near the end of the file (within the trailing 2 KiB window, after the header).
  const minEofStart = Math.max(headerOffset + 8, size - PDF_EOF_WINDOW);
  const eofOffset = lastIndexOfBytes(bytes, PDF_EOF_MARKER, size - PDF_EOF_MARKER.length, minEofStart);
  if (eofOffset < 0) {
    throw new MalformedError("Missing %%EOF trailer marker near end of PDF");
  }

  if (policy.pdf.rejectActiveContent) {
    let i = headerOffset + 8;
    while (i < size) {
      if (bytes[i] !== 0x2f /* / */) {
        i++;
        continue;
      }

      const tokenOffset = i;
      let j = i + 1;
      let decoded = "";
      let tooLong = false;

      while (j < size) {
        const b = bytes[j] as number;
        if (isPdfWhitespace(b) || isPdfDelimiter(b)) break;

        if (!tooLong) {
          if (b === 0x23 /* # */ && j + 2 < size) {
            const hi = hexVal(bytes[j + 1] as number);
            const lo = hexVal(bytes[j + 2] as number);
            if (hi >= 0 && lo >= 0) {
              decoded += String.fromCharCode((hi << 4) | lo);
              j += 3;
            } else {
              decoded += "#";
              j += 1;
            }
          } else {
            decoded += String.fromCharCode(b);
            j += 1;
          }
          if (decoded.length > MAX_DECODED_NAME_LEN) {
            tooLong = true;
          }
        } else {
          j += 1;
        }
      }

      if (!tooLong && DANGEROUS_PDF_NAMES.has(decoded)) {
        return {
          ok: false,
          code: "PDF_ACTIVE_CONTENT",
          message: `PDF contains active content token /${decoded}`,
          details: { token: `/${decoded}`, offset: tokenOffset },
        };
      }

      // `j` is guaranteed >= `i + 1`; if `bytes[j]` is `/`, next iteration inspects that name.
      i = j;
    }
  }

  return { ok: true, meta: {} };
}
