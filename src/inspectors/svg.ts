/**
 * SVG inspector: fatal UTF-8 decode + linear XML/HTML token & attribute scanner
 * with HTML/XML entity decoding and CSS `url(...)` / `@import` inspection.
 *
 * Security invariants:
 * - Zero backtracking regexes on untrusted file content.
 * - Every loop strictly advances its cursor and enforces a hard iteration cap.
 * - Fails closed (`MALFORMED_FILE`) on invalid UTF-8, null bytes, or truncated markup.
 */

import { LoopGuard, MalformedError } from "../bytes.js";
import type { InspectorResult, ResolvedPolicy } from "../types.js";

/** Hard cap on markup tokens processed per SVG document. */
const MAX_SVG_TOKENS = 131_072;
/** Hard cap on attributes parsed per start tag or processing instruction. */
const MAX_ATTRS_PER_TAG = 2048;

/** ASCII whitespace and control character codes. */
const CHAR_TAB = 0x09;
const CHAR_LF = 0x0a;
const CHAR_FF = 0x0c;
const CHAR_CR = 0x0d;
const CHAR_SPACE = 0x20;
const CHAR_DOUBLE_QUOTE = 0x22;
const CHAR_HASH = 0x23;
const CHAR_AMPERSAND = 0x26;
const CHAR_SINGLE_QUOTE = 0x27;
const CHAR_LEFT_PAREN = 0x28;
const CHAR_RIGHT_PAREN = 0x29;
const CHAR_ASTERISK = 0x2a;
const CHAR_PLUS = 0x2b;
const CHAR_HYPHEN = 0x2d;
const CHAR_DOT = 0x2e;
const CHAR_SLASH = 0x2f;
const CHAR_DIGIT_0 = 0x30;
const CHAR_DIGIT_9 = 0x39;
const CHAR_COLON = 0x3a;
const CHAR_SEMICOLON = 0x3b;
const CHAR_LESS_THAN = 0x3c;
const CHAR_EQUALS = 0x3d;
const CHAR_GREATER_THAN = 0x3e;
const CHAR_QUESTION = 0x3f;
const CHAR_UPPER_A = 0x41;
const CHAR_UPPER_F = 0x46;
const CHAR_UPPER_X = 0x58;
const CHAR_UPPER_Z = 0x5a;
const CHAR_LEFT_BRACKET = 0x5b;
const CHAR_BACKSLASH = 0x5c;
const CHAR_RIGHT_BRACKET = 0x5d;
const CHAR_UNDERSCORE = 0x5f;
const CHAR_LOWER_A = 0x61;
const CHAR_LOWER_F = 0x66;
const CHAR_LOWER_X = 0x78;
const CHAR_LOWER_Z = 0x7a;
const ASCII_CASE_BIT = 0x20;
const NON_ASCII_MIN = 0x80;

/** Unicode decoding bounds and numeric-reference limits. */
const UNICODE_BOM = 0xfeff;
const UNICODE_MAX_CODE_POINT = 0x10ffff;
const UNICODE_OVERFLOW_CLAMP = 0x110000;
const UTF16_SURROGATE_MIN = 0xd800;
const UTF16_SURROGATE_MAX = 0xdfff;
const DECIMAL_RADIX = 10;
const HEX_RADIX = 16;
const HEX_LETTER_OFFSET = 10;
const CSS_HEX_SHIFT_BITS = 4;
const INVALID_HEX_NIBBLE = -1;
const MAX_NAMED_ENTITY_LENGTH = 16;
const MAX_COMPACT_SCHEME_LENGTH = 64;
const MAX_CSS_HEX_ESCAPE_DIGITS = 6;

/** Markup and CSS syntax token lengths. */
const NUMERIC_ENTITY_PREFIX_LENGTH = 2; // "&#"
const HEX_ENTITY_PREFIX_LENGTH = 3; // "&#x"
const CSS_COMMENT_OPEN_LENGTH = 2; // "/*"
const CSS_COMMENT_CLOSE_LENGTH = 2; // "*/"
const CSS_URL_PAREN_OFFSET = 3; // offset of "(" in "url("
const CSS_URL_PREFIX_LENGTH = 4; // "url(".length
/** CSS function name that starts a URL token. */
const CSS_URL_NAME = "url";
/** First UTF-16 code unit outside ASCII; CSS treats every such character as an identifier character. */
const FIRST_NON_ASCII_CODE_UNIT = 0x80;
const CSS_IMAGE_SET_PREFIX_LENGTH = 10; // "image-set(".length
const CSS_IMPORT_PREFIX_LENGTH = 7; // "@import".length
const SCHEME_RELATIVE_PREFIX_LENGTH = 2; // "//".length
const COMMENT_OPEN_LENGTH = 4; // "<!--".length
const COMMENT_CLOSE_LENGTH = 3; // "-->".length
const CDATA_OPEN_LENGTH = 9; // "<![CDATA[".length
const CDATA_CLOSE_LENGTH = 3; // "]]>".length
const BANG_DECLARATION_PREFIX_LENGTH = 2; // "<!".length
const BANG_DECLARATION_LOOKAHEAD_LENGTH = 10; // "<!doctype ".length
const DOCTYPE_KEYWORD_END_OFFSET = 9; // "<!doctype".length
const ENTITY_KEYWORD_END_OFFSET = 8; // "<!entity".length
const XML_PI_OPEN_LENGTH = 2; // "<?".length
const XML_PI_CLOSE_LENGTH = 2; // "?>".length
const CLOSING_TAG_OPEN_LENGTH = 2; // "</".length

const utf8Fatal = new TextDecoder("utf-8", { fatal: true });

const BLOCKED_ACTIVE_ELEMENTS: ReadonlySet<string> = new Set([
  "script",
  "foreignobject",
  "iframe",
  "embed",
  "object",
  "applet",
  "base",
  "meta",
  "link",
  "handler",
  "listener",
  // XSLT roots (`<xsl:stylesheet>` / `<xsl:transform>`).
  "stylesheet",
  "transform",
]);

const ACTIVE_URI_ATTRS: ReadonlySet<string> = new Set([
  "href",
  "xlink:href",
  "src",
  "action",
  "formaction",
]);

const SMIL_VALUE_ATTRS: ReadonlySet<string> = new Set(["to", "from", "values", "by"]);

const EXTERNAL_URI_ATTRS: ReadonlySet<string> = new Set([
  "href",
  "xlink:href",
  "src",
  "srcset",
  "poster",
  "action",
  "formaction",
  "ping",
  "background",
  "codebase",
]);

/** `data:` URIs considered inert: raster image media types only. */
const INERT_DATA_URI_PREFIXES = [
  "data:image/png",
  "data:image/jpeg",
  "data:image/jpg",
  "data:image/webp",
  "data:image/gif",
] as const;

/**
 * The only `<?xml-stylesheet?>` type accepted. Browsers run an XSLT transform for several
 * other types (`text/xsl`, `text/xml`, `application/xhtml+xml`, `application/rss+xml`, ...),
 * so anything else is rejected rather than listed.
 */
const CSS_STYLESHEET_TYPE = "text/css";
/** XSLT namespace; declaring it enables "simplified" stylesheets on any element (`xsl:version`). */
const XSLT_NAMESPACE_URI = "http://www.w3.org/1999/XSL/Transform";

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
function isXmlSpace(charCode: number): boolean {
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
function isNameStart(charCode: number): boolean {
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
function isNameChar(charCode: number): boolean {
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
function parseHexDigit(charCode: number): number {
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
function localNameOf(lowerName: string): string {
  const colonIndex = lowerName.lastIndexOf(":");
  return colonIndex >= 0 ? lowerName.slice(colonIndex + 1) : lowerName;
}

/**
 * Check whether a decoded numeric code point is a valid non-null Unicode scalar value.
 *
 * @param codePoint - Candidate code point decoded from an entity or CSS escape.
 * @returns `true` if `codePoint` is safe to emit with `String.fromCodePoint`.
 */
function isEmittableCodePoint(codePoint: number): boolean {
  return (
    codePoint > 0 &&
    codePoint <= UNICODE_MAX_CODE_POINT &&
    (codePoint < UTF16_SURROGATE_MIN || codePoint > UTF16_SURROGATE_MAX)
  );
}

/**
 * Linear single-pass decoder for numeric (`&#106;`, `&#x6a;`, with or without `;`)
 * and common named HTML/XML character references. Null code points are dropped so
 * `java&#0;script:` cannot split scheme tokens.
 *
 * @param input - Raw attribute or text value potentially containing character references.
 * @returns The decoded string with recognized references replaced.
 */
export function decodeEntities(input: string): string {
  if (!input.includes("&")) return input;
  let decodedOutput = "";
  let cursor = 0;
  const inputLength = input.length;

  while (cursor < inputLength) {
    const charCode = input.charCodeAt(cursor);
    if (charCode !== CHAR_AMPERSAND) {
      decodedOutput += input[cursor] as string;
      cursor++;
      continue;
    }

    if (
      cursor + NUMERIC_ENTITY_PREFIX_LENGTH < inputLength &&
      input.charCodeAt(cursor + 1) === CHAR_HASH
    ) {
      const radixIndicator = input.charCodeAt(cursor + NUMERIC_ENTITY_PREFIX_LENGTH);
      if (radixIndicator === CHAR_LOWER_X || radixIndicator === CHAR_UPPER_X) {
        let scanIndex = cursor + HEX_ENTITY_PREFIX_LENGTH;
        let codePoint = 0;
        let digitCount = 0;
        while (scanIndex < inputLength) {
          const hexNibble = parseHexDigit(input.charCodeAt(scanIndex));
          if (hexNibble < 0) break;
          codePoint = Math.min(UNICODE_OVERFLOW_CLAMP, codePoint * HEX_RADIX + hexNibble);
          scanIndex++;
          digitCount++;
        }
        if (digitCount > 0) {
          if (scanIndex < inputLength && input.charCodeAt(scanIndex) === CHAR_SEMICOLON) {
            scanIndex++;
          }
          if (isEmittableCodePoint(codePoint)) {
            decodedOutput += String.fromCodePoint(codePoint);
          }
          cursor = scanIndex;
          continue;
        }
      } else {
        let scanIndex = cursor + NUMERIC_ENTITY_PREFIX_LENGTH;
        let codePoint = 0;
        let digitCount = 0;
        while (scanIndex < inputLength) {
          const digitCode = input.charCodeAt(scanIndex);
          if (digitCode < CHAR_DIGIT_0 || digitCode > CHAR_DIGIT_9) break;
          codePoint = Math.min(
            UNICODE_OVERFLOW_CLAMP,
            codePoint * DECIMAL_RADIX + (digitCode - CHAR_DIGIT_0),
          );
          scanIndex++;
          digitCount++;
        }
        if (digitCount > 0) {
          if (scanIndex < inputLength && input.charCodeAt(scanIndex) === CHAR_SEMICOLON) {
            scanIndex++;
          }
          if (isEmittableCodePoint(codePoint)) {
            decodedOutput += String.fromCodePoint(codePoint);
          }
          cursor = scanIndex;
          continue;
        }
      }
    } else {
      // Named entity `&name;`.
      let scanIndex = cursor + 1;
      while (scanIndex < inputLength && scanIndex - cursor <= MAX_NAMED_ENTITY_LENGTH) {
        const nameCharCode = input.charCodeAt(scanIndex);
        const isAlphaNum =
          (nameCharCode >= CHAR_UPPER_A && nameCharCode <= CHAR_UPPER_Z) ||
          (nameCharCode >= CHAR_LOWER_A && nameCharCode <= CHAR_LOWER_Z) ||
          (nameCharCode >= CHAR_DIGIT_0 && nameCharCode <= CHAR_DIGIT_9);
        if (!isAlphaNum) break;
        scanIndex++;
      }
      if (
        scanIndex > cursor + 1 &&
        scanIndex < inputLength &&
        input.charCodeAt(scanIndex) === CHAR_SEMICOLON
      ) {
        const entityName = input.slice(cursor + 1, scanIndex).toLowerCase();
        const replacement = NAMED_ENTITIES.get(entityName);
        if (replacement !== undefined) {
          decodedOutput += replacement;
          cursor = scanIndex + 1;
          continue;
        }
      }
    }

    decodedOutput += "&";
    cursor++;
  }

  return decodedOutput;
}

/**
 * Strip ASCII control characters and whitespace (`<= 0x20`) and lowercase ASCII,
 * matching browser URI scheme normalization (defeats `java\t\nscript:`).
 *
 * @param decoded - Entity-decoded URI string.
 * @returns Compacted lowercase prefix capped at {@link MAX_COMPACT_SCHEME_LENGTH} characters.
 */
function compactUriForScheme(decoded: string): string {
  let compacted = "";
  for (
    let index = 0;
    index < decoded.length && compacted.length < MAX_COMPACT_SCHEME_LENGTH;
    index++
  ) {
    const charCode = decoded.charCodeAt(index);
    if (charCode <= CHAR_SPACE) continue;
    compacted +=
      charCode >= CHAR_UPPER_A && charCode <= CHAR_UPPER_Z
        ? String.fromCharCode(charCode | ASCII_CASE_BIT)
        : (decoded[index] as string);
  }
  return compacted;
}

/**
 * Trim leading and trailing ASCII control characters and spaces (`<= 0x20`).
 *
 * @param decoded - Input string to trim.
 * @returns The trimmed substring.
 */
function trimControlAndSpace(decoded: string): string {
  let startIndex = 0;
  while (startIndex < decoded.length && decoded.charCodeAt(startIndex) <= CHAR_SPACE) startIndex++;
  let endIndex = decoded.length;
  while (endIndex > startIndex && decoded.charCodeAt(endIndex - 1) <= CHAR_SPACE) endIndex--;
  return decoded.slice(startIndex, endIndex);
}

/**
 * Check whether a compacted URI is a `data:` URI with an inert raster image media type
 * (`png`, `jpeg`, `jpg`, `webp`, `gif`) followed by `,` or `;`.
 *
 * @param compactUri - Output of {@link compactUriForScheme}.
 * @returns `true` only for allowlisted raster `data:` URIs.
 */
function isInertDataUri(compactUri: string): boolean {
  for (const prefix of INERT_DATA_URI_PREFIXES) {
    if (compactUri.startsWith(prefix)) {
      const delimiterChar = compactUri[prefix.length];
      return delimiterChar === "," || delimiterChar === ";";
    }
  }
  return false;
}

/**
 * Read the RFC 3986 scheme (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"`) of a
 * compacted, lowercased URI without using a regex.
 *
 * @param compactUri - Output of {@link compactUriForScheme}.
 * @returns The scheme without its colon, or `undefined` if the URI has no scheme.
 */
function readUriScheme(compactUri: string): string | undefined {
  const firstCharCode = compactUri.charCodeAt(0);
  if (!(firstCharCode >= CHAR_LOWER_A && firstCharCode <= CHAR_LOWER_Z)) return undefined;
  for (let index = 1; index < compactUri.length; index++) {
    const charCode = compactUri.charCodeAt(index);
    if (charCode === CHAR_COLON) return compactUri.slice(0, index);
    const isSchemeChar =
      (charCode >= CHAR_LOWER_A && charCode <= CHAR_LOWER_Z) ||
      (charCode >= CHAR_DIGIT_0 && charCode <= CHAR_DIGIT_9) ||
      charCode === CHAR_PLUS ||
      charCode === CHAR_HYPHEN ||
      charCode === CHAR_DOT;
    if (!isSchemeChar) return undefined;
  }
  return undefined;
}

/**
 * Check whether a compacted URI is scheme-relative (`//host`), including the backslash
 * forms browsers normalize to `//` (`\\host`, `/\host`, `\/host`).
 *
 * @param compactUri - Output of {@link compactUriForScheme}.
 * @returns `true` if the URI starts with two slash or backslash characters.
 */
function isSchemeRelativeUri(compactUri: string): boolean {
  if (compactUri.length < SCHEME_RELATIVE_PREFIX_LENGTH) return false;
  const first = compactUri.charCodeAt(0);
  const second = compactUri.charCodeAt(1);
  return (
    (first === CHAR_SLASH || first === CHAR_BACKSLASH) &&
    (second === CHAR_SLASH || second === CHAR_BACKSLASH)
  );
}

/**
 * Detect active/executable URIs: `javascript:`, `vbscript:`, and every `data:` URI
 * except inert raster images (so `data:image/svg+xml`, `data:text/html`,
 * `data:application/xhtml+xml`, `data:text/xsl`, bare `data:,` … are all active).
 *
 * @param rawValue - Raw attribute or CSS URI value before entity decoding.
 * @returns `true` if the value resolves to an active URI, otherwise `false`.
 */
function hasActiveUriScheme(rawValue: string): boolean {
  const compactScheme = compactUriForScheme(decodeEntities(rawValue));
  if (compactScheme.startsWith("javascript:") || compactScheme.startsWith("vbscript:")) {
    return true;
  }
  return compactScheme.startsWith("data:") && !isInertDataUri(compactScheme);
}

/**
 * Detect references that leave the document: any URI with a scheme (`http:`, `https:`,
 * `file:`, `ftp:`, `ws:` …) other than an inert raster `data:` image, and any
 * scheme-relative `//host` reference.
 *
 * @param rawValue - Raw attribute or CSS URI value before entity decoding.
 * @returns `true` if the value references an external resource, otherwise `false`.
 */
function hasExternalUriScheme(rawValue: string): boolean {
  const compactScheme = compactUriForScheme(decodeEntities(rawValue));
  if (isSchemeRelativeUri(compactScheme)) return true;
  return readUriScheme(compactScheme) !== undefined && !isInertDataUri(compactScheme);
}

/**
 * Split a string on XML whitespace without a regex, dropping empty tokens.
 *
 * @param value - String to split.
 * @returns The non-empty whitespace-separated tokens.
 */
function splitOnXmlSpace(value: string): string[] {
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
 * List every URI an attribute value can make the browser fetch.
 *
 * @param localAttrName - Lowercased local attribute name.
 * @param rawValue - Raw attribute value.
 * @returns `;`-separated SMIL values, the URL of each `srcset` candidate, each `ping`
 *   URL, or the whole value for single-URI attributes.
 */
function uriCandidatesOf(localAttrName: string, rawValue: string): string[] {
  if (SMIL_VALUE_ATTRS.has(localAttrName)) return decodeEntities(rawValue).split(";");
  if (localAttrName === "srcset") {
    return decodeEntities(rawValue)
      .split(",")
      .map((candidate) => splitOnXmlSpace(candidate)[0] ?? "");
  }
  if (localAttrName === "ping") return splitOnXmlSpace(decodeEntities(rawValue));
  return [rawValue];
}

/**
 * Check whether a UTF-16 code unit can be part of a CSS identifier (ASCII letters, digits,
 * `-`, `_`, or any non-ASCII character).
 *
 * @param charCode - UTF-16 code unit.
 * @returns `true` for identifier characters.
 */
function isCssIdentCodeUnit(charCode: number): boolean {
  const lowerCharCode = charCode | ASCII_CASE_BIT;
  return (
    (lowerCharCode >= CHAR_LOWER_A && lowerCharCode <= CHAR_LOWER_Z) ||
    (charCode >= CHAR_DIGIT_0 && charCode <= CHAR_DIGIT_9) ||
    charCode === CHAR_HYPHEN ||
    charCode === CHAR_UNDERSCORE ||
    charCode >= FIRST_NON_ASCII_CODE_UNIT
  );
}

/**
 * Check whether normalized CSS ends with a `url` identifier, so a following `(` opens a URL.
 *
 * @param normalizedCss - CSS emitted so far.
 * @returns `true` if the text ends in `url` (any case) not preceded by an identifier character.
 */
function endsWithUrlFunctionName(normalizedCss: string): boolean {
  const nameStart = normalizedCss.length - CSS_URL_NAME.length;
  if (nameStart < 0 || normalizedCss.slice(nameStart).toLowerCase() !== CSS_URL_NAME) return false;
  return nameStart === 0 || !isCssIdentCodeUnit(normalizedCss.charCodeAt(nameStart - 1));
}

/**
 * Strip CSS comments and decode CSS `\XXXXXX` backslash escapes linearly, following
 * CSS Syntax §3.3 preprocessing (`\r\n`, `\r`, `\f` → `\n`) and tokenization: `/*` inside a
 * string or an unquoted `url(...)` is text, quotes inside an unquoted `url(...)` do not open a
 * string, and `\<newline>` inside a string is a line continuation.
 *
 * @param css - CSS text with XML/HTML entities already decoded (CDATA content is never decoded).
 * @returns Normalized CSS text with comments and escapes resolved.
 */
function normalizeCss(css: string): string {
  const entityDecoded = css.replaceAll("\r\n", "\n").replaceAll("\r", "\n").replaceAll("\f", "\n");
  let normalizedOutput = "";
  let cursor = 0;
  let stringQuoteCharCode = 0;
  // Inside an unquoted url(...) token, which runs to the next ")" with no comments or strings.
  let inUnquotedUrl = false;
  const sourceLength = entityDecoded.length;

  while (cursor < sourceLength) {
    const charCode = entityDecoded.charCodeAt(cursor);
    // CSS comment: /* ... */ (only outside strings)
    if (
      stringQuoteCharCode === 0 &&
      !inUnquotedUrl &&
      charCode === CHAR_SLASH &&
      cursor + 1 < sourceLength &&
      entityDecoded.charCodeAt(cursor + 1) === CHAR_ASTERISK
    ) {
      const commentEndIndex = entityDecoded.indexOf("*/", cursor + CSS_COMMENT_OPEN_LENGTH);
      if (commentEndIndex < 0) break;
      cursor = commentEndIndex + CSS_COMMENT_CLOSE_LENGTH;
      continue;
    }
    // CSS backslash escape: \XXXXXX, \<newline> (string continuation) or \<char>
    if (charCode === CHAR_BACKSLASH && cursor + 1 < sourceLength) {
      if (stringQuoteCharCode !== 0 && entityDecoded.charCodeAt(cursor + 1) === CHAR_LF) {
        cursor += 2;
        continue;
      }
      const firstHexNibble = parseHexDigit(entityDecoded.charCodeAt(cursor + 1));
      if (firstHexNibble >= 0) {
        let scanIndex = cursor + 1;
        let codePoint = 0;
        let digitCount = 0;
        while (scanIndex < sourceLength && digitCount < MAX_CSS_HEX_ESCAPE_DIGITS) {
          const hexNibble = parseHexDigit(entityDecoded.charCodeAt(scanIndex));
          if (hexNibble < 0) break;
          codePoint = (codePoint << CSS_HEX_SHIFT_BITS) | hexNibble;
          scanIndex++;
          digitCount++;
        }
        // CSS consumes one optional trailing whitespace character after a hex escape.
        if (scanIndex < sourceLength && isXmlSpace(entityDecoded.charCodeAt(scanIndex))) {
          scanIndex++;
        }
        if (isEmittableCodePoint(codePoint)) {
          normalizedOutput += String.fromCodePoint(codePoint);
        }
        cursor = scanIndex;
        continue;
      }
      normalizedOutput += entityDecoded[cursor + 1] as string;
      cursor += 2;
      continue;
    }
    if (inUnquotedUrl) {
      // Quotes make a bad-url token, which still runs to ")".
      if (charCode === CHAR_RIGHT_PAREN) inUnquotedUrl = false;
    } else if (stringQuoteCharCode !== 0) {
      // An unescaped newline ends a CSS string (bad-string token).
      if (charCode === stringQuoteCharCode || charCode === CHAR_LF) stringQuoteCharCode = 0;
    } else if (charCode === CHAR_DOUBLE_QUOTE || charCode === CHAR_SINGLE_QUOTE) {
      stringQuoteCharCode = charCode;
    } else if (charCode === CHAR_LEFT_PAREN && endsWithUrlFunctionName(normalizedOutput)) {
      let peekIndex = cursor + 1;
      while (peekIndex < sourceLength && isXmlSpace(entityDecoded.charCodeAt(peekIndex))) {
        peekIndex++;
      }
      const firstArgCharCode = entityDecoded.charCodeAt(peekIndex);
      inUnquotedUrl =
        firstArgCharCode !== CHAR_DOUBLE_QUOTE && firstArgCharCode !== CHAR_SINGLE_QUOTE;
    }
    normalizedOutput += entityDecoded[cursor] as string;
    cursor++;
  }
  return normalizedOutput;
}

/**
 * Extract the argument of a CSS function call starting at its opening `(`.
 *
 * @param css - Normalized CSS string.
 * @param openParenIndex - Index of the `(` token.
 * @returns The extracted argument text and the offset immediately after the closing `)`.
 */
function extractCssFunctionArg(css: string, openParenIndex: number): { arg: string; next: number } {
  let cursor = openParenIndex + 1;
  const cssLength = css.length;
  while (cursor < cssLength && css.charCodeAt(cursor) <= CHAR_SPACE) cursor++;
  if (
    cursor < cssLength &&
    (css.charCodeAt(cursor) === CHAR_DOUBLE_QUOTE || css.charCodeAt(cursor) === CHAR_SINGLE_QUOTE)
  ) {
    const quoteCharCode = css.charCodeAt(cursor);
    cursor++;
    const argStartIndex = cursor;
    while (cursor < cssLength && css.charCodeAt(cursor) !== quoteCharCode) cursor++;
    const arg = css.slice(argStartIndex, cursor);
    if (cursor < cssLength) cursor++;
    while (cursor < cssLength && css.charCodeAt(cursor) !== CHAR_RIGHT_PAREN) cursor++;
    return { arg, next: cursor < cssLength ? cursor + 1 : cssLength };
  }
  const argStartIndex = cursor;
  while (cursor < cssLength && css.charCodeAt(cursor) !== CHAR_RIGHT_PAREN) cursor++;
  return {
    arg: css.slice(argStartIndex, cursor),
    next: cursor < cssLength ? cursor + 1 : cssLength,
  };
}

/**
 * Apply the active-content and external-reference policies to one CSS resource reference.
 *
 * @param target - Raw reference taken from `url(...)`, `image-set(...)`, or `@import`.
 * @param policy - Resolved guard policy.
 * @param construct - CSS construct name used in rejection messages (for example `"url()"`).
 * @returns A rejection result if the reference is disallowed, otherwise `undefined`.
 */
function checkCssReference(
  target: string,
  policy: ResolvedPolicy,
  construct: string,
): InspectorResult | undefined {
  if (policy.svg.rejectActiveContent && hasActiveUriScheme(target)) {
    return {
      ok: false,
      code: "SVG_ACTIVE_CONTENT",
      message: `SVG CSS ${construct} contains an active URI scheme`,
    };
  }
  if (policy.svg.rejectExternalReferences && hasExternalUriScheme(target)) {
    return {
      ok: false,
      code: "SVG_EXTERNAL_REFERENCE",
      message: `SVG CSS ${construct} references an external resource`,
      details: { url: trimControlAndSpace(target) },
    };
  }
  return undefined;
}

/**
 * Check every quoted string inside an `image-set(...)` argument list, tracking nested parentheses.
 *
 * @param css - Normalized CSS string.
 * @param argsStartIndex - Index immediately after `image-set(`.
 * @param policy - Resolved guard policy.
 * @returns The offset after the closing `)` and an optional rejection verdict.
 */
function scanImageSetArgs(
  css: string,
  argsStartIndex: number,
  policy: ResolvedPolicy,
): { next: number; rejection?: InspectorResult } {
  const cssLength = css.length;
  let cursor = argsStartIndex;
  let parenDepth = 1;
  while (cursor < cssLength && parenDepth > 0) {
    const charCode = css.charCodeAt(cursor);
    if (charCode === CHAR_DOUBLE_QUOTE || charCode === CHAR_SINGLE_QUOTE) {
      const closingQuoteIndex = css.indexOf(css[cursor] as string, cursor + 1);
      const stringEndIndex = closingQuoteIndex < 0 ? cssLength : closingQuoteIndex;
      const rejection = checkCssReference(
        css.slice(cursor + 1, stringEndIndex),
        policy,
        "image-set()",
      );
      if (rejection !== undefined) return { next: stringEndIndex, rejection };
      cursor = stringEndIndex + 1;
      continue;
    }
    if (charCode === CHAR_LEFT_PAREN) parenDepth++;
    else if (charCode === CHAR_RIGHT_PAREN) parenDepth--;
    cursor++;
  }
  return { next: cursor };
}

/**
 * Scan CSS text for active URI schemes, `url(...)` / `image-set(...)` references, and `@import` rules.
 *
 * @param rawCss - Raw CSS content from a `<style>` block or attribute value.
 * @param policy - Resolved guard policy controlling active-content and external-reference checks.
 * @param allowDirectSchemeCheck - When `true`, also reject bare `javascript:`/`vbscript:`/`data:text/html` strings.
 * @returns A rejection result if disallowed CSS content is found, otherwise `undefined`.
 */
function scanCss(
  rawCss: string,
  policy: ResolvedPolicy,
  allowDirectSchemeCheck: boolean,
): InspectorResult | undefined {
  const { rejectActiveContent, rejectExternalReferences } = policy.svg;
  if (!rejectActiveContent && !rejectExternalReferences) return undefined;

  const normalizedCss = normalizeCss(rawCss);
  const lowerCss = normalizedCss.toLowerCase();

  if (rejectActiveContent && allowDirectSchemeCheck) {
    if (hasActiveUriScheme(normalizedCss)) {
      return {
        ok: false,
        code: "SVG_ACTIVE_CONTENT",
        message: "SVG style contains an active URI scheme",
      };
    }
    if (
      lowerCss.includes("javascript:") ||
      lowerCss.includes("vbscript:") ||
      lowerCss.includes("data:text/html")
    ) {
      return {
        ok: false,
        code: "SVG_ACTIVE_CONTENT",
        message: "SVG style contains active script content",
      };
    }
  }

  // Scan every `url(...)` token linearly.
  let urlSearchOffset = 0;
  while (urlSearchOffset < lowerCss.length) {
    const matchIndex = lowerCss.indexOf("url(", urlSearchOffset);
    if (matchIndex < 0) break;
    const precedingCharCode = matchIndex > 0 ? lowerCss.charCodeAt(matchIndex - 1) : 0;
    const precededByIdentChar =
      (precedingCharCode >= CHAR_LOWER_A && precedingCharCode <= CHAR_LOWER_Z) ||
      (precedingCharCode >= CHAR_DIGIT_0 && precedingCharCode <= CHAR_DIGIT_9) ||
      precedingCharCode === CHAR_HYPHEN ||
      precedingCharCode === CHAR_UNDERSCORE;
    if (!precededByIdentChar) {
      const { arg, next } = extractCssFunctionArg(normalizedCss, matchIndex + CSS_URL_PAREN_OFFSET);
      const rejection = checkCssReference(arg, policy, "url()");
      if (rejection !== undefined) return rejection;
      urlSearchOffset = Math.max(matchIndex + CSS_URL_PREFIX_LENGTH, next);
    } else {
      urlSearchOffset = matchIndex + CSS_URL_PREFIX_LENGTH;
    }
  }

  // Scan `image-set("..." 1x, ...)` (also matches `-webkit-image-set(`); bare `url()`
  // candidates inside it are covered by the loop above.
  let imageSetSearchOffset = 0;
  while (imageSetSearchOffset < lowerCss.length) {
    const matchIndex = lowerCss.indexOf("image-set(", imageSetSearchOffset);
    if (matchIndex < 0) break;
    const argsStartIndex = matchIndex + CSS_IMAGE_SET_PREFIX_LENGTH;
    const { next, rejection } = scanImageSetArgs(normalizedCss, argsStartIndex, policy);
    if (rejection !== undefined) return rejection;
    imageSetSearchOffset = Math.max(argsStartIndex, next);
  }

  // Scan `@import "..."` / `@import '...'` (`@import url(...)` is already handled above).
  let importSearchOffset = 0;
  while (importSearchOffset < lowerCss.length) {
    const matchIndex = lowerCss.indexOf("@import", importSearchOffset);
    if (matchIndex < 0) break;
    let scanIndex = matchIndex + CSS_IMPORT_PREFIX_LENGTH;
    while (scanIndex < normalizedCss.length && normalizedCss.charCodeAt(scanIndex) <= CHAR_SPACE) {
      scanIndex++;
    }
    if (
      scanIndex < normalizedCss.length &&
      (normalizedCss.charCodeAt(scanIndex) === CHAR_DOUBLE_QUOTE ||
        normalizedCss.charCodeAt(scanIndex) === CHAR_SINGLE_QUOTE)
    ) {
      const quoteCharCode = normalizedCss.charCodeAt(scanIndex);
      scanIndex++;
      const targetStartIndex = scanIndex;
      while (
        scanIndex < normalizedCss.length &&
        normalizedCss.charCodeAt(scanIndex) !== quoteCharCode
      ) {
        scanIndex++;
      }
      const importTarget = normalizedCss.slice(targetStartIndex, scanIndex);
      const rejection = checkCssReference(importTarget, policy, "@import");
      if (rejection !== undefined) return rejection;
      importSearchOffset = Math.max(matchIndex + CSS_IMPORT_PREFIX_LENGTH, scanIndex + 1);
    } else {
      importSearchOffset = matchIndex + CSS_IMPORT_PREFIX_LENGTH;
    }
  }

  return undefined;
}

/**
 * Validate a single parsed SVG element or processing-instruction attribute against policy rules.
 *
 * @param rawName - Original attribute name preserving case.
 * @param rawValue - Raw attribute value string (empty if `hasValue` is `false`).
 * @param hasValue - Whether the attribute included an `= value` assignment.
 * @param policy - Resolved guard policy.
 * @returns A rejection result if the attribute violates policy, otherwise `undefined`.
 */
function checkAttribute(
  rawName: string,
  rawValue: string,
  hasValue: boolean,
  policy: ResolvedPolicy,
): InspectorResult | undefined {
  const lowerAttrName = rawName.toLowerCase();
  const localAttrName = localNameOf(lowerAttrName);
  const { rejectActiveContent, rejectExternalReferences } = policy.svg;
  const isXmlNamespaceAttr = lowerAttrName === "xmlns" || lowerAttrName.startsWith("xmlns:");

  if (rejectActiveContent) {
    if (lowerAttrName.startsWith("on") || localAttrName.startsWith("on")) {
      return {
        ok: false,
        code: "SVG_ACTIVE_CONTENT",
        message: `Blocked SVG event handler attribute "${rawName}"`,
        details: { attribute: rawName },
      };
    }

    if (
      isXmlNamespaceAttr &&
      trimControlAndSpace(decodeEntities(rawValue)) === XSLT_NAMESPACE_URI
    ) {
      return {
        ok: false,
        code: "SVG_ACTIVE_CONTENT",
        message: `Blocked XSLT namespace declaration "${rawName}"`,
        details: { attribute: rawName },
      };
    }

    if (hasValue && localAttrName === "attributename") {
      const targetAttr = trimControlAndSpace(decodeEntities(rawValue)).toLowerCase();
      if (localNameOf(targetAttr).startsWith("on") || targetAttr.startsWith("on")) {
        return {
          ok: false,
          code: "SVG_ACTIVE_CONTENT",
          message: `Blocked SVG animation targeting event attribute "${targetAttr}"`,
          details: { attribute: rawName, target: targetAttr },
        };
      }
    }

    if (hasValue && (ACTIVE_URI_ATTRS.has(lowerAttrName) || ACTIVE_URI_ATTRS.has(localAttrName))) {
      if (hasActiveUriScheme(rawValue)) {
        return {
          ok: false,
          code: "SVG_ACTIVE_CONTENT",
          message: `Blocked active URI in SVG attribute "${rawName}"`,
          details: { attribute: rawName },
        };
      }
    }

    if (hasValue && SMIL_VALUE_ATTRS.has(localAttrName)) {
      // Decode entities BEFORE splitting SMIL `;`-delimited value lists so
      // `&#x6a;` semicolons are not mistaken for SMIL list separators.
      const valueParts = decodeEntities(rawValue).split(";");
      for (const part of valueParts) {
        if (hasActiveUriScheme(part)) {
          return {
            ok: false,
            code: "SVG_ACTIVE_CONTENT",
            message: `Blocked active URI in SVG SMIL attribute "${rawName}"`,
            details: { attribute: rawName },
          };
        }
      }
    }
  }

  if (
    rejectExternalReferences &&
    hasValue &&
    !isXmlNamespaceAttr &&
    (EXTERNAL_URI_ATTRS.has(lowerAttrName) ||
      EXTERNAL_URI_ATTRS.has(localAttrName) ||
      SMIL_VALUE_ATTRS.has(localAttrName))
  ) {
    for (const candidate of uriCandidatesOf(localAttrName, rawValue)) {
      if (hasExternalUriScheme(candidate)) {
        return {
          ok: false,
          code: "SVG_EXTERNAL_REFERENCE",
          message: `Blocked external reference in SVG attribute "${rawName}"`,
          details: { attribute: rawName },
        };
      }
    }
  }

  if (hasValue && localAttrName === "style") {
    const cssVerdict = scanCss(decodeEntities(rawValue), policy, true);
    if (cssVerdict !== undefined) return cssVerdict;
  } else if (
    hasValue &&
    !isXmlNamespaceAttr &&
    (rawValue.includes("(") || rawValue.includes("&") || rawValue.includes("\\"))
  ) {
    const cssVerdict = scanCss(decodeEntities(rawValue), policy, false);
    if (cssVerdict !== undefined) return cssVerdict;
  }

  return undefined;
}

/**
 * Skip a `<! ... >` markup declaration starting at `startOffset`, honoring quoted strings
 * and nested `[...]` internal subsets.
 *
 * @param text - Decoded SVG document string.
 * @param startOffset - Offset of the leading `<` in `<!`.
 * @returns The index immediately after the closing `>`.
 * @throws {MalformedError} If the declaration is unterminated.
 */
function skipBangDeclaration(text: string, startOffset: number): number {
  let cursor = startOffset + BANG_DECLARATION_PREFIX_LENGTH;
  let bracketDepth = 0;
  let quoteCharCode = 0;
  while (cursor < text.length) {
    const charCode = text.charCodeAt(cursor);
    if (quoteCharCode !== 0) {
      if (charCode === quoteCharCode) quoteCharCode = 0;
    } else if (charCode === CHAR_DOUBLE_QUOTE || charCode === CHAR_SINGLE_QUOTE) {
      quoteCharCode = charCode;
    } else if (charCode === CHAR_LEFT_BRACKET) {
      bracketDepth++;
    } else if (charCode === CHAR_RIGHT_BRACKET) {
      if (bracketDepth > 0) bracketDepth--;
    } else if (charCode === CHAR_GREATER_THAN && bracketDepth === 0) {
      return cursor + 1;
    }
    cursor++;
  }
  throw new MalformedError("Unterminated declaration in SVG", { offset: startOffset });
}

/**
 * Parse and validate attributes inside a start tag (`>` / `/>`) or processing instruction (`?>`).
 *
 * @param text - Decoded SVG document string.
 * @param startOffset - Index immediately after the tag or PI target name.
 * @param policy - Resolved guard policy.
 * @param stopAtQuestionClose - When `true`, stop at `?>` instead of `>` or `/>`.
 * @param attributeSink - Optional map receiving every parsed attribute (lowercased name → raw value).
 * @returns Next scan offset, self-closing flag, and optional rejection verdict.
 * @throws {MalformedError} If the tag or any attribute value is truncated or malformed, or an
 *   attribute is repeated while `attributeSink` is collecting them.
 */
function parseAttributesAndCheck(
  text: string,
  startOffset: number,
  policy: ResolvedPolicy,
  stopAtQuestionClose = false,
  attributeSink?: Map<string, string>,
): { next: number; selfClosing: boolean; rejection?: InspectorResult } {
  const textLength = text.length;
  const attributeLoop = new LoopGuard(MAX_ATTRS_PER_TAG, "SVG attribute");
  let cursor = startOffset;

  for (;;) {
    while (cursor < textLength && isXmlSpace(text.charCodeAt(cursor))) cursor++;
    if (cursor >= textLength) throw new MalformedError("Unterminated tag in SVG");

    if (stopAtQuestionClose) {
      if (
        text.charCodeAt(cursor) === CHAR_QUESTION &&
        cursor + 1 < textLength &&
        text.charCodeAt(cursor + 1) === CHAR_GREATER_THAN
      ) {
        return { next: cursor + XML_PI_CLOSE_LENGTH, selfClosing: true };
      }
    } else {
      if (text.charCodeAt(cursor) === CHAR_GREATER_THAN) {
        return { next: cursor + 1, selfClosing: false };
      }
      if (
        text.charCodeAt(cursor) === CHAR_SLASH &&
        cursor + 1 < textLength &&
        text.charCodeAt(cursor + 1) === CHAR_GREATER_THAN
      ) {
        return { next: cursor + 2, selfClosing: true };
      }
    }

    const attrStartOffset = cursor;
    if (!isNameStart(text.charCodeAt(cursor))) {
      throw new MalformedError("Unexpected character while parsing SVG attributes", {
        offset: cursor,
      });
    }
    cursor++;
    while (cursor < textLength && isNameChar(text.charCodeAt(cursor))) cursor++;
    const attributeName = text.slice(attrStartOffset, cursor);

    while (cursor < textLength && isXmlSpace(text.charCodeAt(cursor))) cursor++;
    let attributeValue = "";
    let hasValue = false;

    if (cursor < textLength && text.charCodeAt(cursor) === CHAR_EQUALS) {
      hasValue = true;
      cursor++;
      while (cursor < textLength && isXmlSpace(text.charCodeAt(cursor))) cursor++;
      if (cursor >= textLength) {
        throw new MalformedError("Missing attribute value in SVG", { attribute: attributeName });
      }

      const quoteCharCode = text.charCodeAt(cursor);
      if (quoteCharCode === CHAR_DOUBLE_QUOTE || quoteCharCode === CHAR_SINGLE_QUOTE) {
        cursor++;
        const valueStartIndex = cursor;
        const closingQuoteIndex = text.indexOf(
          quoteCharCode === CHAR_DOUBLE_QUOTE ? '"' : "'",
          cursor,
        );
        if (closingQuoteIndex < 0) {
          throw new MalformedError("Unterminated quoted attribute value in SVG", {
            attribute: attributeName,
          });
        }
        attributeValue = text.slice(valueStartIndex, closingQuoteIndex);
        cursor = closingQuoteIndex + 1;
      } else {
        const valueStartIndex = cursor;
        while (cursor < textLength) {
          const charCode = text.charCodeAt(cursor);
          if (
            isXmlSpace(charCode) ||
            charCode === CHAR_GREATER_THAN ||
            charCode === CHAR_LESS_THAN
          ) {
            break;
          }
          if (
            !stopAtQuestionClose &&
            charCode === CHAR_SLASH &&
            cursor + 1 < textLength &&
            text.charCodeAt(cursor + 1) === CHAR_GREATER_THAN
          ) {
            break;
          }
          if (
            stopAtQuestionClose &&
            charCode === CHAR_QUESTION &&
            cursor + 1 < textLength &&
            text.charCodeAt(cursor + 1) === CHAR_GREATER_THAN
          ) {
            break;
          }
          cursor++;
        }
        if (cursor === valueStartIndex) {
          throw new MalformedError("Empty unquoted attribute value in SVG", {
            attribute: attributeName,
          });
        }
        attributeValue = text.slice(valueStartIndex, cursor);
      }
    }

    if (attributeSink !== undefined) {
      // Browsers disagree on which duplicate wins (Gecko: first, case-sensitive), so allow none.
      const sinkKey = attributeName.toLowerCase();
      if (attributeSink.has(sinkKey)) {
        throw new MalformedError("Duplicate pseudo-attribute in SVG processing instruction", {
          attribute: attributeName,
        });
      }
      attributeSink.set(sinkKey, attributeValue);
    }
    const rejection = checkAttribute(attributeName, attributeValue, hasValue, policy);
    if (rejection !== undefined) {
      return { next: cursor, selfClosing: false, rejection };
    }

    attributeLoop.step(attrStartOffset, cursor);
  }
}

/**
 * Reject `<?xml-stylesheet?>` instructions that are not plain CSS (XSLT transforms) or load a `data:` stylesheet.
 *
 * @param pseudoAttributes - Parsed pseudo-attributes of the instruction (lowercased names).
 * @returns A rejection result if the stylesheet is active content, otherwise `undefined`.
 */
function checkStylesheetInstruction(
  pseudoAttributes: ReadonlyMap<string, string>,
): InspectorResult | undefined {
  const declaredType = trimControlAndSpace(decodeEntities(pseudoAttributes.get("type") ?? ""));
  const parameterIndex = declaredType.indexOf(";");
  const mediaType = trimControlAndSpace(
    parameterIndex >= 0 ? declaredType.slice(0, parameterIndex) : declaredType,
  ).toLowerCase();
  if (pseudoAttributes.has("type") && mediaType !== CSS_STYLESHEET_TYPE) {
    return {
      ok: false,
      code: "SVG_ACTIVE_CONTENT",
      message: `Blocked <?xml-stylesheet?> of type "${mediaType}" (only text/css is allowed)`,
      details: { type: mediaType },
    };
  }
  const href = compactUriForScheme(decodeEntities(pseudoAttributes.get("href") ?? ""));
  if (href.startsWith("data:")) {
    return {
      ok: false,
      code: "SVG_ACTIVE_CONTENT",
      message: "Blocked <?xml-stylesheet?> with a data: URI",
    };
  }
  return undefined;
}

/**
 * Validate an SVG document with fatal UTF-8 decoding and a linear token/CSS security scan.
 *
 * Enforces policy toggles for active elements/attributes/URIs (`SVG_ACTIVE_CONTENT`),
 * external network references (`SVG_EXTERNAL_REFERENCE`), and DTD/entity declarations
 * (`SVG_DTD_DISALLOWED`).
 *
 * @param bytes - Untrusted SVG file bytes.
 * @param policy - Resolved guard policy containing SVG security flags.
 * @returns `{ ok: true, meta: {} }` when safe, or a structured rejection result.
 * @throws {MalformedError} If UTF-8 is invalid, null bytes exist, markup is truncated, or `<svg>` root is missing.
 */
export function inspectSvg(bytes: Uint8Array, policy: ResolvedPolicy): InspectorResult {
  let text: string;
  try {
    text = utf8Fatal.decode(bytes);
  } catch {
    throw new MalformedError("SVG contains invalid UTF-8 sequences");
  }

  if (text.charCodeAt(0) === UNICODE_BOM) {
    text = text.slice(1);
  }
  if (text.includes("\0")) {
    throw new MalformedError("SVG contains null bytes");
  }

  const textLength = text.length;
  const tokenLoop = new LoopGuard(MAX_SVG_TOKENS, "SVG token");
  let cursor = 0;
  let sawSvgRoot = false;
  let styleDepth = 0;
  // All text and CDATA inside <style>, scanned once at </style> so comments or CDATA
  // boundaries cannot split a CSS token (`ur<!--x-->l(` → `url(`).
  let styleText = "";

  while (cursor < textLength) {
    const tagStartIndex = text.indexOf("<", cursor);
    // Text after the last tag inside an open <style> is reported as an unclosed <style> below.
    if (tagStartIndex < 0) break;

    if (tagStartIndex > cursor && styleDepth > 0) {
      styleText += decodeEntities(text.slice(cursor, tagStartIndex));
    }

    const tokenStartOffset = cursor;
    let nextOffset: number;

    if (text.startsWith("<!--", tagStartIndex)) {
      const commentBodyStart = tagStartIndex + COMMENT_OPEN_LENGTH;
      const commentEndIndex = text.indexOf("-->", commentBodyStart);
      if (commentEndIndex < 0) {
        throw new MalformedError("Unterminated XML comment in SVG", { offset: tagStartIndex });
      }
      // XML 1.0 §2.5 forbids `--` in a comment and a trailing `-` before `-->`; this also
      // closes the HTML `--!>` terminator differential. HTML additionally ends `<!-->` and
      // `<!--->` at once, so markup an XML parser sees as comment text would run as HTML.
      const commentBody = text.slice(commentBodyStart, commentEndIndex);
      if (
        commentBody.includes("--") ||
        commentBody.endsWith("-") ||
        commentBody.startsWith(">") ||
        commentBody.startsWith("->")
      ) {
        throw new MalformedError("Malformed XML comment in SVG", { offset: tagStartIndex });
      }
      nextOffset = commentEndIndex + COMMENT_CLOSE_LENGTH;
    } else if (text.startsWith("<![CDATA[", tagStartIndex)) {
      // HTML only honours CDATA (exact case) inside SVG content; elsewhere it is a bogus
      // comment that ends at the first ">", so CDATA before the root is rejected.
      if (!sawSvgRoot) {
        throw new MalformedError("CDATA section before the <svg> root element", {
          offset: tagStartIndex,
        });
      }
      const cdataEndIndex = text.indexOf("]]>", tagStartIndex + CDATA_OPEN_LENGTH);
      if (cdataEndIndex < 0) {
        throw new MalformedError("Unterminated CDATA section in SVG", { offset: tagStartIndex });
      }
      if (styleDepth > 0) {
        styleText += text.slice(tagStartIndex + CDATA_OPEN_LENGTH, cdataEndIndex);
      }
      nextOffset = cdataEndIndex + CDATA_CLOSE_LENGTH;
    } else if (text.startsWith("<!", tagStartIndex)) {
      const declarationPrefix = text
        .slice(
          tagStartIndex + BANG_DECLARATION_PREFIX_LENGTH,
          tagStartIndex + BANG_DECLARATION_LOOKAHEAD_LENGTH,
        )
        .toLowerCase();
      const doctypeDelimiterOffset = tagStartIndex + DOCTYPE_KEYWORD_END_OFFSET;
      const isDoctype =
        declarationPrefix.startsWith("doctype") &&
        (doctypeDelimiterOffset >= textLength ||
          isXmlSpace(text.charCodeAt(doctypeDelimiterOffset)) ||
          text[doctypeDelimiterOffset] === "[" ||
          text[doctypeDelimiterOffset] === ">");
      const entityDelimiterOffset = tagStartIndex + ENTITY_KEYWORD_END_OFFSET;
      const isEntity =
        declarationPrefix.startsWith("entity") &&
        (entityDelimiterOffset >= textLength ||
          isXmlSpace(text.charCodeAt(entityDelimiterOffset)) ||
          text[entityDelimiterOffset] === "%" ||
          text[entityDelimiterOffset] === ">");

      if (policy.svg.rejectDtd && (isDoctype || isEntity)) {
        return {
          ok: false,
          code: "SVG_DTD_DISALLOWED",
          message: isEntity
            ? "SVG <!ENTITY> declarations are disallowed"
            : "SVG <!DOCTYPE> declarations are disallowed",
        };
      }
      if (!isDoctype && !isEntity) {
        // e.g. `<![cdata[` or `<!x "><img onerror=...>">`: HTML ends these at the first ">".
        throw new MalformedError("Unsupported markup declaration in SVG", {
          offset: tagStartIndex,
        });
      }
      nextOffset = skipBangDeclaration(text, tagStartIndex);
    } else if (text.startsWith("<?", tagStartIndex)) {
      const piEndIndex = text.indexOf("?>", tagStartIndex + XML_PI_OPEN_LENGTH);
      if (piEndIndex < 0) {
        throw new MalformedError("Unterminated processing instruction in SVG", {
          offset: tagStartIndex,
        });
      }
      if (text.slice(tagStartIndex + XML_PI_OPEN_LENGTH, piEndIndex).includes(">")) {
        throw new MalformedError("Processing instruction in SVG contains '>'", {
          offset: tagStartIndex,
        });
      }
      let nameEndIndex = tagStartIndex + XML_PI_OPEN_LENGTH;
      while (nameEndIndex < piEndIndex && isNameChar(text.charCodeAt(nameEndIndex))) nameEndIndex++;
      const piTarget = text.slice(tagStartIndex + XML_PI_OPEN_LENGTH, nameEndIndex).toLowerCase();
      if (piTarget === "xml-stylesheet") {
        const pseudoAttributes = new Map<string, string>();
        const parsedPi = parseAttributesAndCheck(
          text,
          nameEndIndex,
          policy,
          true,
          pseudoAttributes,
        );
        if (parsedPi.rejection !== undefined) return parsedPi.rejection;
        if (policy.svg.rejectActiveContent) {
          const stylesheetRejection = checkStylesheetInstruction(pseudoAttributes);
          if (stylesheetRejection !== undefined) return stylesheetRejection;
        }
      }
      nextOffset = piEndIndex + XML_PI_CLOSE_LENGTH;
    } else if (text.startsWith("</", tagStartIndex)) {
      let scanIndex = tagStartIndex + CLOSING_TAG_OPEN_LENGTH;
      if (scanIndex >= textLength || !isNameStart(text.charCodeAt(scanIndex))) {
        throw new MalformedError("Malformed closing tag in SVG", { offset: tagStartIndex });
      }
      scanIndex++;
      while (scanIndex < textLength && isNameChar(text.charCodeAt(scanIndex))) scanIndex++;
      const closingLocalName = localNameOf(
        text.slice(tagStartIndex + CLOSING_TAG_OPEN_LENGTH, scanIndex).toLowerCase(),
      );
      while (scanIndex < textLength && isXmlSpace(text.charCodeAt(scanIndex))) scanIndex++;
      if (scanIndex >= textLength || text.charCodeAt(scanIndex) !== CHAR_GREATER_THAN) {
        throw new MalformedError("Unterminated closing tag in SVG", { offset: tagStartIndex });
      }
      if (closingLocalName === "style" && styleDepth > 0) {
        styleDepth--;
        if (styleDepth === 0) {
          const cssRejection = scanCss(styleText, policy, true);
          if (cssRejection !== undefined) return cssRejection;
          styleText = "";
        }
      }
      nextOffset = scanIndex + 1;
    } else {
      let scanIndex = tagStartIndex + 1;
      if (scanIndex >= textLength || !isNameStart(text.charCodeAt(scanIndex))) {
        throw new MalformedError("Malformed element tag in SVG", { offset: tagStartIndex });
      }
      scanIndex++;
      while (scanIndex < textLength && isNameChar(text.charCodeAt(scanIndex))) scanIndex++;
      const rawTagName = text.slice(tagStartIndex + 1, scanIndex);
      const localTagName = localNameOf(rawTagName.toLowerCase());

      if (!sawSvgRoot) {
        if (localTagName !== "svg") {
          throw new MalformedError(`Expected <svg> root element, found <${rawTagName}>`);
        }
        sawSvgRoot = true;
      }

      if (policy.svg.rejectActiveContent && BLOCKED_ACTIVE_ELEMENTS.has(localTagName)) {
        return {
          ok: false,
          code: "SVG_ACTIVE_CONTENT",
          message: `Blocked active SVG element <${rawTagName}>`,
          details: { element: localTagName },
        };
      }

      const parsedTag = parseAttributesAndCheck(text, scanIndex, policy, false);
      if (parsedTag.rejection !== undefined) return parsedTag.rejection;
      if (localTagName === "style" && !parsedTag.selfClosing) styleDepth++;
      nextOffset = parsedTag.next;
    }

    tokenLoop.step(tokenStartOffset, nextOffset);
    cursor = nextOffset;
  }

  if (!sawSvgRoot) {
    throw new MalformedError("SVG document has no <svg> root element");
  }
  if (styleDepth > 0) {
    throw new MalformedError("Unclosed <style> element in SVG");
  }

  return { ok: true, meta: {} };
}
