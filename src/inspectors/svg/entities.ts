/**
 * Character classification helpers and linear HTML/XML entity decoder shared
 * across the SVG inspector modules.
 *
 * Security invariants:
 * - Zero backtracking regexes on untrusted input.
 * - Uses a `Map` for named entities so `&constructor;` never hits `Object.prototype`.
 * - Drops null code points so `java&#0;script:` cannot split URI scheme tokens.
 */

/** ASCII whitespace and control character codes. */
export const CHAR_TAB = 0x09;
export const CHAR_LF = 0x0a;
export const CHAR_FF = 0x0c;
export const CHAR_CR = 0x0d;
export const CHAR_SPACE = 0x20;
const CHAR_HASH = 0x23;
export const CHAR_PLUS = 0x2b;
export const CHAR_HYPHEN = 0x2d;
export const CHAR_DOT = 0x2e;
export const CHAR_DIGIT_0 = 0x30;
export const CHAR_DIGIT_9 = 0x39;
export const CHAR_COLON = 0x3a;
const CHAR_SEMICOLON = 0x3b;
export const CHAR_UPPER_A = 0x41;
const CHAR_UPPER_F = 0x46;
const CHAR_UPPER_X = 0x58;
export const CHAR_UPPER_Z = 0x5a;
export const CHAR_UNDERSCORE = 0x5f;
export const CHAR_LOWER_A = 0x61;
const CHAR_LOWER_F = 0x66;
const CHAR_LOWER_X = 0x78;
export const CHAR_LOWER_Z = 0x7a;
export const ASCII_CASE_BIT = 0x20;
export const NON_ASCII_MIN = 0x80;

/** Unicode decoding bounds and numeric-reference limits. */
const UNICODE_MAX_CODE_POINT = 0x10ffff;
const UNICODE_OVERFLOW_CLAMP = 0x110000;
const UTF16_SURROGATE_MIN = 0xd800;
const UTF16_SURROGATE_MAX = 0xdfff;
const DECIMAL_RADIX = 10;
const HEX_RADIX = 16;
const HEX_LETTER_OFFSET = 10;
const INVALID_HEX_NIBBLE = -1;
const MAX_NAMED_ENTITY_LENGTH = 16;
const NUMERIC_ENTITY_PREFIX_LENGTH = 2; // "&#"
const HEX_ENTITY_PREFIX_LENGTH = 3; // "&#x"

/** Named character references; a `Map` so `&constructor;` cannot resolve to `Object.prototype` members. */
const NAMED_ENTITIES: ReadonlyMap<string, string> = new Map([
  ["amp", "&"],
  ["lt", "<"],
  ["gt", ">"],
  ["quot", '"'],
  ["apos", "'"],
  ["colon", ":"],
  ["tab", "\t"],
  ["newline", "\n"],
  ["sol", "/"],
  ["bsol", "\\"],
  ["lpar", "("],
  ["rpar", ")"],
  ["nbsp", " "],
  ["comma", ","],
  ["semi", ";"],
  ["commat", "@"],
  ["period", "."],
  ["excl", "!"],
  ["quest", "?"],
  ["num", "#"],
  ["equals", "="],
  ["plus", "+"],
]);

/**
 * Check whether a character code is XML/CSS whitespace (`SP`, `HT`, `LF`, `CR`, `FF`).
 *
 * @param charCode - UTF-16 code unit to test.
 * @returns `true` if `charCode` is treated as whitespace, otherwise `false`.
 */
export function isXmlSpace(charCode: number): boolean {
  return (
    charCode === CHAR_SPACE ||
    charCode === CHAR_TAB ||
    charCode === CHAR_LF ||
    charCode === CHAR_CR ||
    charCode === CHAR_FF
  );
}

/**
 * Check whether a character code may start an XML element or attribute name.
 *
 * @param charCode - UTF-16 code unit to test.
 * @returns `true` for ASCII letters, `_`, `:`, or non-ASCII code units.
 */
export function isNameStart(charCode: number): boolean {
  return (
    (charCode >= CHAR_UPPER_A && charCode <= CHAR_UPPER_Z) ||
    (charCode >= CHAR_LOWER_A && charCode <= CHAR_LOWER_Z) ||
    charCode === CHAR_UNDERSCORE ||
    charCode === CHAR_COLON ||
    charCode >= NON_ASCII_MIN
  );
}

/**
 * Check whether a character code may continue an XML element or attribute name.
 *
 * @param charCode - UTF-16 code unit to test.
 * @returns `true` for name-start characters, ASCII digits, `-`, or `.`.
 */
export function isNameChar(charCode: number): boolean {
  return (
    isNameStart(charCode) ||
    (charCode >= CHAR_DIGIT_0 && charCode <= CHAR_DIGIT_9) ||
    charCode === CHAR_HYPHEN ||
    charCode === CHAR_DOT
  );
}

/**
 * Parse a single hexadecimal digit character code into its numeric value (`0`–`15`).
 *
 * @param charCode - UTF-16 code unit representing a candidate hex digit.
 * @returns The numeric nibble value (`0`–`15`), or `-1` if not a valid hex digit.
 */
export function parseHexDigit(charCode: number): number {
  if (charCode >= CHAR_DIGIT_0 && charCode <= CHAR_DIGIT_9) return charCode - CHAR_DIGIT_0;
  if (charCode >= CHAR_UPPER_A && charCode <= CHAR_UPPER_F) {
    return charCode - CHAR_UPPER_A + HEX_LETTER_OFFSET;
  }
  if (charCode >= CHAR_LOWER_A && charCode <= CHAR_LOWER_F) {
    return charCode - CHAR_LOWER_A + HEX_LETTER_OFFSET;
  }
  return INVALID_HEX_NIBBLE;
}

/**
 * Extract the local name after the last namespace colon in a lowercased qualified XML name.
 *
 * @param lowerName - Lowercased element or attribute name (for example `"xlink:href"`).
 * @returns The unqualified local name (for example `"href"`).
 */
export function localNameOf(lowerName: string): string {
  const colonIndex = lowerName.lastIndexOf(":");
  return colonIndex >= 0 ? lowerName.slice(colonIndex + 1) : lowerName;
}

/**
 * Check whether a decoded numeric code point is a valid non-null Unicode scalar value.
 *
 * @param codePoint - Candidate code point decoded from an entity or CSS escape.
 * @returns `true` if `codePoint` is safe to emit with `String.fromCodePoint`.
 */
export function isEmittableCodePoint(codePoint: number): boolean {
  return (
    codePoint > 0 &&
    codePoint <= UNICODE_MAX_CODE_POINT &&
    (codePoint < UTF16_SURROGATE_MIN || codePoint > UTF16_SURROGATE_MAX)
  );
}

/**
 * Trim leading and trailing ASCII control characters and spaces (`<= 0x20`).
 *
 * @param decoded - Input string to trim.
 * @returns The trimmed substring.
 */
export function trimControlAndSpace(decoded: string): string {
  let startIndex = 0;
  while (startIndex < decoded.length && decoded.charCodeAt(startIndex) <= CHAR_SPACE) startIndex++;
  let endIndex = decoded.length;
  while (endIndex > startIndex && decoded.charCodeAt(endIndex - 1) <= CHAR_SPACE) endIndex--;
  return decoded.slice(startIndex, endIndex);
}

/**
 * Split a string on XML whitespace without a regex, dropping empty tokens.
 *
 * @param value - String to split.
 * @returns The non-empty whitespace-separated tokens.
 */
export function splitOnXmlSpace(value: string): string[] {
  const tokens: string[] = [];
  let tokenStart = -1;
  for (let index = 0; index <= value.length; index++) {
    const isBoundary = index === value.length || isXmlSpace(value.charCodeAt(index));
    if (isBoundary) {
      if (tokenStart >= 0) tokens.push(value.slice(tokenStart, index));
      tokenStart = -1;
    } else if (tokenStart < 0) {
      tokenStart = index;
    }
  }
  return tokens;
}

/**
 * Decode a numeric character reference (`&#106;`, `&#x6a;`, with or without `;`).
 *
 * @param input - Source string containing the reference.
 * @param ampersandIndex - Offset of the leading `&`.
 * @returns Replacement string and exclusive end offset, or `undefined` if not a numeric entity.
 */
function parseNumericEntity(
  input: string,
  ampersandIndex: number,
): { replacement: string; endIndex: number } | undefined {
  const inputLength = input.length;
  const radixIndicator = input.charCodeAt(ampersandIndex + NUMERIC_ENTITY_PREFIX_LENGTH);
  const isHex = radixIndicator === CHAR_LOWER_X || radixIndicator === CHAR_UPPER_X;
  const radix = isHex ? HEX_RADIX : DECIMAL_RADIX;
  let scanIndex =
    ampersandIndex + (isHex ? HEX_ENTITY_PREFIX_LENGTH : NUMERIC_ENTITY_PREFIX_LENGTH);
  let codePoint = 0;
  let digitCount = 0;

  while (scanIndex < inputLength) {
    const charCode = input.charCodeAt(scanIndex);
    const digitValue = isHex
      ? parseHexDigit(charCode)
      : charCode >= CHAR_DIGIT_0 && charCode <= CHAR_DIGIT_9
        ? charCode - CHAR_DIGIT_0
        : INVALID_HEX_NIBBLE;
    if (digitValue < 0) break;
    codePoint = Math.min(UNICODE_OVERFLOW_CLAMP, codePoint * radix + digitValue);
    scanIndex++;
    digitCount++;
  }
  if (digitCount === 0) return undefined;
  if (scanIndex < inputLength && input.charCodeAt(scanIndex) === CHAR_SEMICOLON) scanIndex++;
  return {
    replacement: isEmittableCodePoint(codePoint) ? String.fromCodePoint(codePoint) : "",
    endIndex: scanIndex,
  };
}

/**
 * Decode a known named HTML/XML character reference (`&colon;`, `&amp;`, ...).
 *
 * @param input - Source string containing the reference.
 * @param ampersandIndex - Offset of the leading `&`.
 * @returns Replacement string and exclusive end offset, or `undefined` if unrecognized.
 */
function parseNamedEntity(
  input: string,
  ampersandIndex: number,
): { replacement: string; endIndex: number } | undefined {
  const inputLength = input.length;
  let scanIndex = ampersandIndex + 1;
  while (scanIndex < inputLength && scanIndex - ampersandIndex <= MAX_NAMED_ENTITY_LENGTH) {
    const nameCharCode = input.charCodeAt(scanIndex);
    const isAlphaNum =
      (nameCharCode >= CHAR_UPPER_A && nameCharCode <= CHAR_UPPER_Z) ||
      (nameCharCode >= CHAR_LOWER_A && nameCharCode <= CHAR_LOWER_Z) ||
      (nameCharCode >= CHAR_DIGIT_0 && nameCharCode <= CHAR_DIGIT_9);
    if (!isAlphaNum) break;
    scanIndex++;
  }
  if (
    scanIndex <= ampersandIndex + 1 ||
    scanIndex >= inputLength ||
    input.charCodeAt(scanIndex) !== CHAR_SEMICOLON
  ) {
    return undefined;
  }
  const replacement = NAMED_ENTITIES.get(input.slice(ampersandIndex + 1, scanIndex).toLowerCase());
  return replacement === undefined ? undefined : { replacement, endIndex: scanIndex + 1 };
}

/**
 * Linear single-pass decoder for numeric (`&#106;`, `&#x6a;`, with or without `;`)
 * and common named HTML/XML character references. Null code points are dropped so
 * `java&#0;script:` cannot split scheme tokens.
 *
 * Jumps between `&` positions and flushes untouched spans lazily so inputs with no
 * recognized entities (such as repeated `&#`) return the original string with zero allocations.
 *
 * @param input - Raw attribute or text value potentially containing character references.
 * @returns The decoded string with recognized references replaced.
 */
export function decodeEntities(input: string): string {
  let cursor = input.indexOf("&");
  if (cursor < 0) return input;
  let chunks: string[] | undefined;
  let lastFlushedIndex = 0;

  while (cursor >= 0 && cursor < input.length) {
    let decoded: { replacement: string; endIndex: number } | undefined;
    const nextChar = cursor + 1 < input.length ? input.charCodeAt(cursor + 1) : 0;
    if (nextChar === CHAR_HASH) {
      if (cursor + NUMERIC_ENTITY_PREFIX_LENGTH < input.length) {
        const thirdChar = input.charCodeAt(cursor + NUMERIC_ENTITY_PREFIX_LENGTH);
        if (
          (thirdChar >= CHAR_DIGIT_0 && thirdChar <= CHAR_DIGIT_9) ||
          thirdChar === CHAR_LOWER_X ||
          thirdChar === CHAR_UPPER_X
        ) {
          decoded = parseNumericEntity(input, cursor);
        }
      }
    } else if (
      (nextChar >= CHAR_UPPER_A && nextChar <= CHAR_UPPER_Z) ||
      (nextChar >= CHAR_LOWER_A && nextChar <= CHAR_LOWER_Z)
    ) {
      decoded = parseNamedEntity(input, cursor);
    }
    if (decoded !== undefined) {
      if (chunks === undefined) chunks = [];
      if (cursor > lastFlushedIndex) chunks.push(input.slice(lastFlushedIndex, cursor));
      if (decoded.replacement.length > 0) chunks.push(decoded.replacement);
      lastFlushedIndex = decoded.endIndex;
      cursor = input.indexOf("&", decoded.endIndex);
    } else {
      cursor = input.indexOf("&", cursor + 1);
    }
  }

  if (chunks === undefined) return input;
  if (lastFlushedIndex < input.length) chunks.push(input.slice(lastFlushedIndex));
  return chunks.join("");
}
