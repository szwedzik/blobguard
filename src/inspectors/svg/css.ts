/**
 * Linear CSS normalizer and reference scanner for SVG `<style>` blocks and attributes.
 *
 * Security invariants:
 * - Zero regexes on untrusted input.
 * - Tracks CSS string quotes and unquoted `url(...)` tokens so comments inside strings
 *   cannot hide subsequent rules.
 * - Fast-paths clean CSS inputs with zero extra allocations.
 */

import type { InspectorResult, ResolvedPolicy } from "../../types.js";
import {
  ASCII_CASE_BIT,
  CHAR_DIGIT_0,
  CHAR_DIGIT_9,
  CHAR_HYPHEN,
  CHAR_LF,
  CHAR_LOWER_A,
  CHAR_LOWER_Z,
  CHAR_SPACE,
  CHAR_UNDERSCORE,
  NON_ASCII_MIN,
  isEmittableCodePoint,
  isXmlSpace,
  parseHexDigit,
  trimControlAndSpace,
} from "./entities.js";
import { hasActiveUriScheme, hasExternalUriScheme } from "./uri.js";

const CHAR_DOUBLE_QUOTE = 0x22;
const CHAR_SINGLE_QUOTE = 0x27;
const CHAR_LEFT_PAREN = 0x28;
const CHAR_RIGHT_PAREN = 0x29;
const CHAR_ASTERISK = 0x2a;
const CHAR_SLASH = 0x2f;
const CHAR_BACKSLASH = 0x5c;

const CSS_HEX_SHIFT_BITS = 4;
const MAX_CSS_HEX_ESCAPE_DIGITS = 6;
const CSS_COMMENT_OPEN_LENGTH = 2; // "/*"
const CSS_COMMENT_CLOSE_LENGTH = 2; // "*/"
const CSS_URL_PAREN_OFFSET = 3; // offset of "(" in "url("
const CSS_URL_PREFIX_LENGTH = 4; // "url(".length
const CSS_URL_NAME = "url";
const CSS_IMAGE_SET_PREFIX_LENGTH = 10; // "image-set(".length
const CSS_IMPORT_PREFIX_LENGTH = 7; // "@import".length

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
    charCode >= NON_ASCII_MIN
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
 * Check whether the trailing emitted characters end with a standalone `url` identifier.
 *
 * Reads backward across the current unflushed slice and any previously flushed chunks so
 * {@link normalizeCss} avoids building a single giant string with `+=`.
 *
 * @param source - Preprocessed CSS source string.
 * @param chunks - Previously flushed output chunks.
 * @param lastFlushedIndex - Start offset of the active unflushed span inside `source`.
 * @param currentIndex - Exclusive end offset of the active unflushed span inside `source`.
 * @returns `true` if the emitted text ends in `url` (any case) not preceded by an identifier character.
 */
function endsWithUrlInChunks(
  source: string,
  chunks: string[],
  lastFlushedIndex: number,
  currentIndex: number,
): boolean {
  const needed = CSS_URL_NAME.length + 1;
  let tail = source.slice(Math.max(lastFlushedIndex, currentIndex - needed), currentIndex);
  for (let chunkIndex = chunks.length - 1; chunkIndex >= 0 && tail.length < needed; chunkIndex--) {
    const chunk = chunks[chunkIndex] as string;
    const missing = needed - tail.length;
    tail = (chunk.length > missing ? chunk.slice(chunk.length - missing) : chunk) + tail;
  }
  return endsWithUrlFunctionName(tail);
}

/**
 * Decode a CSS backslash escape starting at `cursor` (`\XXXXXX`, `\<newline>`, or `\<char>`).
 *
 * @param source - Preprocessed CSS source string.
 * @param cursor - Offset of the `\` character.
 * @param inString - Whether the scanner is currently inside a quoted CSS string.
 * @returns Emitted replacement string (empty for line continuations or invalid code points) and next offset.
 */
function decodeCssBackslashEscape(
  source: string,
  cursor: number,
  inString: boolean,
): { emitted: string; next: number } {
  const sourceLength = source.length;
  if (inString && source.charCodeAt(cursor + 1) === CHAR_LF) {
    return { emitted: "", next: cursor + 2 };
  }
  if (parseHexDigit(source.charCodeAt(cursor + 1)) < 0) {
    return { emitted: source[cursor + 1] as string, next: cursor + 2 };
  }
  let scanIndex = cursor + 1;
  let codePoint = 0;
  let digitCount = 0;
  while (scanIndex < sourceLength && digitCount < MAX_CSS_HEX_ESCAPE_DIGITS) {
    const hexNibble = parseHexDigit(source.charCodeAt(scanIndex));
    if (hexNibble < 0) break;
    codePoint = (codePoint << CSS_HEX_SHIFT_BITS) | hexNibble;
    scanIndex++;
    digitCount++;
  }
  // CSS consumes one optional trailing whitespace character after a hex escape.
  if (scanIndex < sourceLength && isXmlSpace(source.charCodeAt(scanIndex))) scanIndex++;
  return {
    emitted: isEmittableCodePoint(codePoint) ? String.fromCodePoint(codePoint) : "",
    next: scanIndex,
  };
}

/**
 * Strip CSS comments and decode CSS `\XXXXXX` backslash escapes linearly, following
 * CSS Syntax §3.3 preprocessing (`\r\n`, `\r`, `\f` → `\n`) and tokenization.
 *
 * @param css - CSS text with XML/HTML entities already decoded (CDATA content is never decoded).
 * @returns Normalized CSS text with comments and escapes resolved.
 */
function normalizeCss(css: string): string {
  const hasNewlineToNormalize = css.includes("\r") || css.includes("\f");
  if (!hasNewlineToNormalize && !css.includes("/*") && !css.includes("\\")) return css;
  const source = hasNewlineToNormalize
    ? css.replaceAll("\r\n", "\n").replaceAll("\r", "\n").replaceAll("\f", "\n")
    : css;
  if (!source.includes("/*") && !source.includes("\\")) return source;

  const chunks: string[] = [];
  let lastFlushedIndex = 0;
  let cursor = 0;
  let stringQuote = 0;
  let inUnquotedUrl = false;

  while (cursor < source.length) {
    const charCode = source.charCodeAt(cursor);
    if (
      stringQuote === 0 &&
      !inUnquotedUrl &&
      charCode === CHAR_SLASH &&
      source.charCodeAt(cursor + 1) === CHAR_ASTERISK
    ) {
      if (cursor > lastFlushedIndex) chunks.push(source.slice(lastFlushedIndex, cursor));
      const commentEnd = source.indexOf("*/", cursor + CSS_COMMENT_OPEN_LENGTH);
      cursor = commentEnd < 0 ? source.length : commentEnd + CSS_COMMENT_CLOSE_LENGTH;
      lastFlushedIndex = cursor;
      continue;
    }
    if (charCode === CHAR_BACKSLASH && cursor + 1 < source.length) {
      if (cursor > lastFlushedIndex) chunks.push(source.slice(lastFlushedIndex, cursor));
      const decoded = decodeCssBackslashEscape(source, cursor, stringQuote !== 0);
      if (decoded.emitted.length > 0) chunks.push(decoded.emitted);
      cursor = decoded.next;
      lastFlushedIndex = cursor;
      continue;
    }
    if (inUnquotedUrl) {
      if (charCode === CHAR_RIGHT_PAREN) inUnquotedUrl = false;
    } else if (stringQuote !== 0) {
      if (charCode === stringQuote || charCode === CHAR_LF) stringQuote = 0;
    } else if (charCode === CHAR_DOUBLE_QUOTE || charCode === CHAR_SINGLE_QUOTE) {
      stringQuote = charCode;
    } else if (
      charCode === CHAR_LEFT_PAREN &&
      endsWithUrlInChunks(source, chunks, lastFlushedIndex, cursor)
    ) {
      let peekIndex = cursor + 1;
      while (peekIndex < source.length && isXmlSpace(source.charCodeAt(peekIndex))) peekIndex++;
      const firstArg = source.charCodeAt(peekIndex);
      inUnquotedUrl = firstArg !== CHAR_DOUBLE_QUOTE && firstArg !== CHAR_SINGLE_QUOTE;
    }
    cursor++;
  }
  if (lastFlushedIndex < source.length) chunks.push(source.slice(lastFlushedIndex));
  return chunks.join("");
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
 * Scan every `url(...)` token in normalized CSS.
 *
 * @param normalizedCss - Normalized CSS string.
 * @param lowerCss - Lowercased copy of `normalizedCss`.
 * @param policy - Resolved guard policy.
 * @returns A rejection result if any `url()` target is disallowed, otherwise `undefined`.
 */
function scanCssUrlTokens(
  normalizedCss: string,
  lowerCss: string,
  policy: ResolvedPolicy,
): InspectorResult | undefined {
  let offset = 0;
  while (offset < lowerCss.length) {
    const matchIndex = lowerCss.indexOf("url(", offset);
    if (matchIndex < 0) break;
    const prev = matchIndex > 0 ? lowerCss.charCodeAt(matchIndex - 1) : 0;
    const precededByIdent =
      (prev >= CHAR_LOWER_A && prev <= CHAR_LOWER_Z) ||
      (prev >= CHAR_DIGIT_0 && prev <= CHAR_DIGIT_9) ||
      prev === CHAR_HYPHEN ||
      prev === CHAR_UNDERSCORE;
    if (!precededByIdent) {
      const { arg, next } = extractCssFunctionArg(normalizedCss, matchIndex + CSS_URL_PAREN_OFFSET);
      const rejection = checkCssReference(arg, policy, "url()");
      if (rejection !== undefined) return rejection;
      offset = Math.max(matchIndex + CSS_URL_PREFIX_LENGTH, next);
    } else {
      offset = matchIndex + CSS_URL_PREFIX_LENGTH;
    }
  }
  return undefined;
}

/**
 * Scan every `image-set(...)` (including `-webkit-image-set(...)`) token in normalized CSS.
 *
 * @param normalizedCss - Normalized CSS string.
 * @param lowerCss - Lowercased copy of `normalizedCss`.
 * @param policy - Resolved guard policy.
 * @returns A rejection result if any `image-set()` candidate is disallowed, otherwise `undefined`.
 */
function scanCssImageSetTokens(
  normalizedCss: string,
  lowerCss: string,
  policy: ResolvedPolicy,
): InspectorResult | undefined {
  let offset = 0;
  while (offset < lowerCss.length) {
    const matchIndex = lowerCss.indexOf("image-set(", offset);
    if (matchIndex < 0) break;
    const argsStartIndex = matchIndex + CSS_IMAGE_SET_PREFIX_LENGTH;
    const { next, rejection } = scanImageSetArgs(normalizedCss, argsStartIndex, policy);
    if (rejection !== undefined) return rejection;
    offset = Math.max(argsStartIndex, next);
  }
  return undefined;
}

/**
 * Scan every quoted `@import "..."` / `@import '...'` rule in normalized CSS.
 *
 * @param normalizedCss - Normalized CSS string.
 * @param lowerCss - Lowercased copy of `normalizedCss`.
 * @param policy - Resolved guard policy.
 * @returns A rejection result if any `@import` target is disallowed, otherwise `undefined`.
 */
function scanCssImportRules(
  normalizedCss: string,
  lowerCss: string,
  policy: ResolvedPolicy,
): InspectorResult | undefined {
  let offset = 0;
  while (offset < lowerCss.length) {
    const matchIndex = lowerCss.indexOf("@import", offset);
    if (matchIndex < 0) break;
    let scanIndex = matchIndex + CSS_IMPORT_PREFIX_LENGTH;
    while (scanIndex < normalizedCss.length && normalizedCss.charCodeAt(scanIndex) <= CHAR_SPACE) {
      scanIndex++;
    }
    const quoteChar = normalizedCss.charCodeAt(scanIndex);
    if (quoteChar === CHAR_DOUBLE_QUOTE || quoteChar === CHAR_SINGLE_QUOTE) {
      scanIndex++;
      const targetStart = scanIndex;
      while (
        scanIndex < normalizedCss.length &&
        normalizedCss.charCodeAt(scanIndex) !== quoteChar
      ) {
        scanIndex++;
      }
      const rejection = checkCssReference(
        normalizedCss.slice(targetStart, scanIndex),
        policy,
        "@import",
      );
      if (rejection !== undefined) return rejection;
      offset = Math.max(matchIndex + CSS_IMPORT_PREFIX_LENGTH, scanIndex + 1);
    } else {
      offset = matchIndex + CSS_IMPORT_PREFIX_LENGTH;
    }
  }
  return undefined;
}

/**
 * Scan CSS text for active URI schemes, `url(...)` / `image-set(...)` references, and `@import` rules.
 *
 * @param rawCss - Raw CSS content from a `<style>` block or attribute value.
 * @param policy - Resolved guard policy controlling active-content and external-reference checks.
 * @param allowDirectSchemeCheck - When `true`, also reject bare `javascript:`/`vbscript:`/`data:text/html` strings.
 * @returns A rejection result if disallowed CSS content is found, otherwise `undefined`.
 */
export function scanCss(
  rawCss: string,
  policy: ResolvedPolicy,
  allowDirectSchemeCheck: boolean,
): InspectorResult | undefined {
  const { rejectActiveContent, rejectExternalReferences } = policy.svg;
  if (!rejectActiveContent && !rejectExternalReferences) return undefined;

  const normalizedCss = normalizeCss(rawCss);
  if (!allowDirectSchemeCheck && !normalizedCss.includes("(") && !normalizedCss.includes("@")) {
    return undefined;
  }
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

  return (
    scanCssUrlTokens(normalizedCss, lowerCss, policy) ??
    scanCssImageSetTokens(normalizedCss, lowerCss, policy) ??
    scanCssImportRules(normalizedCss, lowerCss, policy)
  );
}
