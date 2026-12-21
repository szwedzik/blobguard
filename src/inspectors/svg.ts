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

const MAX_SVG_TOKENS = 131_072;
const MAX_ATTRS_PER_TAG = 2048;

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
]);

const ACTIVE_URI_ATTRS: ReadonlySet<string> = new Set([
  "href",
  "xlink:href",
  "src",
  "action",
  "formaction",
]);

const SMIL_VALUE_ATTRS: ReadonlySet<string> = new Set(["to", "from", "values", "by"]);

const EXTERNAL_URI_ATTRS: ReadonlySet<string> = new Set(["href", "xlink:href", "src"]);

const NAMED_ENTITIES: Readonly<Record<string, string>> = Object.freeze({
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  colon: ":",
  tab: "\t",
  newline: "\n",
  sol: "/",
  bsol: "\\",
  lpar: "(",
  rpar: ")",
  nbsp: " ",
});

function isXmlSpace(ch: number): boolean {
  return ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d || ch === 0x0c;
}

function isNameStart(ch: number): boolean {
  return (
    (ch >= 0x41 && ch <= 0x5a) ||
    (ch >= 0x61 && ch <= 0x7a) ||
    ch === 0x5f /* _ */ ||
    ch === 0x3a /* : */ ||
    ch >= 0x80
  );
}

function isNameChar(ch: number): boolean {
  return (
    isNameStart(ch) ||
    (ch >= 0x30 && ch <= 0x39) ||
    ch === 0x2d /* - */ ||
    ch === 0x2e /* . */
  );
}

function hexDigit(ch: number): number {
  if (ch >= 0x30 && ch <= 0x39) return ch - 0x30;
  if (ch >= 0x41 && ch <= 0x46) return ch - 0x41 + 10;
  if (ch >= 0x61 && ch <= 0x66) return ch - 0x61 + 10;
  return -1;
}

function localNameOf(lowerName: string): string {
  const colon = lowerName.lastIndexOf(":");
  return colon >= 0 ? lowerName.slice(colon + 1) : lowerName;
}

/**
 * Linear single-pass decoder for numeric (`&#106;`, `&#x6a;`, with or without `;`)
 * and common named HTML/XML character references. Null code points are dropped so
 * `java&#0;script:` cannot split scheme tokens.
 */
export function decodeEntities(input: string): string {
  if (!input.includes("&")) return input;
  let out = "";
  let i = 0;
  const len = input.length;

  while (i < len) {
    const ch = input.charCodeAt(i);
    if (ch !== 0x26 /* & */) {
      out += input[i] as string;
      i++;
      continue;
    }

    if (i + 2 < len && input.charCodeAt(i + 1) === 0x23 /* # */) {
      const next = input.charCodeAt(i + 2);
      if (next === 0x78 /* x */ || next === 0x58 /* X */) {
        let j = i + 3;
        let cp = 0;
        let digits = 0;
        while (j < len) {
          const d = hexDigit(input.charCodeAt(j));
          if (d < 0) break;
          cp = Math.min(0x110000, cp * 16 + d);
          j++;
          digits++;
        }
        if (digits > 0) {
          if (j < len && input.charCodeAt(j) === 0x3b /* ; */) j++;
          if (cp > 0 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff)) {
            out += String.fromCodePoint(cp);
          }
          i = j;
          continue;
        }
      } else {
        let j = i + 2;
        let cp = 0;
        let digits = 0;
        while (j < len) {
          const c = input.charCodeAt(j);
          if (c < 0x30 || c > 0x39) break;
          cp = Math.min(0x110000, cp * 10 + (c - 0x30));
          j++;
          digits++;
        }
        if (digits > 0) {
          if (j < len && input.charCodeAt(j) === 0x3b /* ; */) j++;
          if (cp > 0 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff)) {
            out += String.fromCodePoint(cp);
          }
          i = j;
          continue;
        }
      }
    } else {
      // Named entity `&name;`
      let j = i + 1;
      while (j < len && j - i <= 16) {
        const c = input.charCodeAt(j);
        const isAlphaNum =
          (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39);
        if (!isAlphaNum) break;
        j++;
      }
      if (j > i + 1 && j < len && input.charCodeAt(j) === 0x3b /* ; */) {
        const name = input.slice(i + 1, j).toLowerCase();
        const decoded = NAMED_ENTITIES[name];
        if (decoded !== undefined) {
          out += decoded;
          i = j + 1;
          continue;
        }
      }
    }

    out += "&";
    i++;
  }

  return out;
}

/**
 * Strip ASCII control characters and whitespace (`<= 0x20`) and lowercase ASCII,
 * matching browser URI scheme normalization (defeats `java\t\nscript:`).
 */
function compactUriForScheme(decoded: string): string {
  let out = "";
  for (let i = 0; i < decoded.length && out.length < 64; i++) {
    const c = decoded.charCodeAt(i);
    if (c <= 0x20) continue;
    out += c >= 0x41 && c <= 0x5a ? String.fromCharCode(c | 0x20) : (decoded[i] as string);
  }
  return out;
}

function trimControlAndSpace(decoded: string): string {
  let start = 0;
  while (start < decoded.length && decoded.charCodeAt(start) <= 0x20) start++;
  let end = decoded.length;
  while (end > start && decoded.charCodeAt(end - 1) <= 0x20) end--;
  return decoded.slice(start, end);
}

function hasActiveUriScheme(rawValue: string): boolean {
  const decoded = decodeEntities(rawValue);
  const compact = compactUriForScheme(decoded);
  if (compact.startsWith("javascript:") || compact.startsWith("vbscript:")) {
    return true;
  }
  if (compact.startsWith("data:text/html")) {
    const after = compact[14];
    return after === undefined || after === "," || after === ";";
  }
  return false;
}

function hasExternalUriScheme(rawValue: string): boolean {
  const decoded = decodeEntities(rawValue);
  const trimmed = trimControlAndSpace(decoded);
  if (trimmed.startsWith("//")) return true;
  const compact = compactUriForScheme(decoded);
  return compact.startsWith("http:") || compact.startsWith("https:");
}

/** Strip CSS comments `/* ... *\/` and decode CSS `\XXXXXX` backslash escapes linearly. */
function normalizeCss(rawCss: string): string {
  const entDecoded = decodeEntities(rawCss);
  let out = "";
  let i = 0;
  const len = entDecoded.length;

  while (i < len) {
    const c = entDecoded.charCodeAt(i);
    // CSS comment /* ... */
    if (c === 0x2f /* / */ && i + 1 < len && entDecoded.charCodeAt(i + 1) === 0x2a /* * */) {
      const end = entDecoded.indexOf("*/", i + 2);
      if (end < 0) break;
      i = end + 2;
      continue;
    }
    // CSS backslash escape
    if (c === 0x5c /* \ */ && i + 1 < len) {
      const firstHex = hexDigit(entDecoded.charCodeAt(i + 1));
      if (firstHex >= 0) {
        let j = i + 1;
        let cp = 0;
        let digits = 0;
        while (j < len && digits < 6) {
          const d = hexDigit(entDecoded.charCodeAt(j));
          if (d < 0) break;
          cp = (cp << 4) | d;
          j++;
          digits++;
        }
        // CSS consumes one optional trailing whitespace after a hex escape
        if (j < len && isXmlSpace(entDecoded.charCodeAt(j))) j++;
        if (cp > 0 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff)) {
          out += String.fromCodePoint(cp);
        }
        i = j;
        continue;
      }
      out += entDecoded[i + 1] as string;
      i += 2;
      continue;
    }
    out += entDecoded[i] as string;
    i++;
  }
  return out;
}

function extractCssFunctionArg(css: string, openParenIndex: number): { arg: string; next: number } {
  let i = openParenIndex + 1;
  const len = css.length;
  while (i < len && css.charCodeAt(i) <= 0x20) i++;
  if (i < len && (css.charCodeAt(i) === 0x22 || css.charCodeAt(i) === 0x27)) {
    const quote = css.charCodeAt(i);
    i++;
    const start = i;
    while (i < len && css.charCodeAt(i) !== quote) i++;
    const arg = css.slice(start, i);
    if (i < len) i++;
    while (i < len && css.charCodeAt(i) !== 0x29 /* ) */) i++;
    return { arg, next: i < len ? i + 1 : len };
  }
  const start = i;
  while (i < len && css.charCodeAt(i) !== 0x29 /* ) */) i++;
  return { arg: css.slice(start, i), next: i < len ? i + 1 : len };
}

function scanCss(
  rawCss: string,
  policy: ResolvedPolicy,
  allowDirectSchemeCheck: boolean,
): InspectorResult | undefined {
  const { rejectActiveContent, rejectExternalReferences } = policy.svg;
  if (!rejectActiveContent && !rejectExternalReferences) return undefined;

  const css = normalizeCss(rawCss);
  const lower = css.toLowerCase();

  if (rejectActiveContent && allowDirectSchemeCheck) {
    if (hasActiveUriScheme(css)) {
      return {
        ok: false,
        code: "SVG_ACTIVE_CONTENT",
        message: "SVG style contains an active URI scheme",
      };
    }
    if (
      lower.includes("javascript:") ||
      lower.includes("vbscript:") ||
      lower.includes("data:text/html")
    ) {
      return {
        ok: false,
        code: "SVG_ACTIVE_CONTENT",
        message: "SVG style contains active script content",
      };
    }
  }

  // Scan every `url(...)` token linearly.
  let pos = 0;
  while (pos < lower.length) {
    const idx = lower.indexOf("url(", pos);
    if (idx < 0) break;
    const prev = idx > 0 ? lower.charCodeAt(idx - 1) : 0;
    const prevIsIdent =
      (prev >= 0x61 && prev <= 0x7a) || (prev >= 0x30 && prev <= 0x39) || prev === 0x2d || prev === 0x5f;
    if (!prevIsIdent) {
      const { arg, next } = extractCssFunctionArg(css, idx + 3);
      if (rejectActiveContent && hasActiveUriScheme(arg)) {
        return {
          ok: false,
          code: "SVG_ACTIVE_CONTENT",
          message: "SVG CSS url() contains an active URI scheme",
        };
      }
      if (rejectExternalReferences && hasExternalUriScheme(arg)) {
        return {
          ok: false,
          code: "SVG_EXTERNAL_REFERENCE",
          message: "SVG CSS url() references an external resource",
          details: { url: trimControlAndSpace(arg) },
        };
      }
      pos = Math.max(idx + 4, next);
    } else {
      pos = idx + 4;
    }
  }

  // Scan `@import "..."` / `@import '...'` (note: `@import url(...)` is already caught above).
  let imp = 0;
  while (imp < lower.length) {
    const idx = lower.indexOf("@import", imp);
    if (idx < 0) break;
    let j = idx + 7;
    while (j < css.length && css.charCodeAt(j) <= 0x20) j++;
    if (j < css.length && (css.charCodeAt(j) === 0x22 || css.charCodeAt(j) === 0x27)) {
      const quote = css.charCodeAt(j);
      j++;
      const start = j;
      while (j < css.length && css.charCodeAt(j) !== quote) j++;
      const target = css.slice(start, j);
      if (rejectActiveContent && hasActiveUriScheme(target)) {
        return {
          ok: false,
          code: "SVG_ACTIVE_CONTENT",
          message: "SVG CSS @import contains an active URI scheme",
        };
      }
      if (rejectExternalReferences && hasExternalUriScheme(target)) {
        return {
          ok: false,
          code: "SVG_EXTERNAL_REFERENCE",
          message: "SVG CSS @import references an external stylesheet",
          details: { url: trimControlAndSpace(target) },
        };
      }
      imp = Math.max(idx + 7, j + 1);
    } else {
      imp = idx + 7;
    }
  }

  return undefined;
}

function checkAttribute(
  rawName: string,
  rawValue: string,
  hasValue: boolean,
  policy: ResolvedPolicy,
): InspectorResult | undefined {
  const attrLower = rawName.toLowerCase();
  const localAttr = localNameOf(attrLower);
  const { rejectActiveContent, rejectExternalReferences } = policy.svg;

  if (rejectActiveContent) {
    if (attrLower.startsWith("on") || localAttr.startsWith("on")) {
      return {
        ok: false,
        code: "SVG_ACTIVE_CONTENT",
        message: `Blocked SVG event handler attribute "${rawName}"`,
        details: { attribute: rawName },
      };
    }

    if (hasValue && localAttr === "attributename") {
      const target = trimControlAndSpace(decodeEntities(rawValue)).toLowerCase();
      if (localNameOf(target).startsWith("on") || target.startsWith("on")) {
        return {
          ok: false,
          code: "SVG_ACTIVE_CONTENT",
          message: `Blocked SVG animation targeting event attribute "${target}"`,
          details: { attribute: rawName, target },
        };
      }
    }

    if (hasValue && (ACTIVE_URI_ATTRS.has(attrLower) || ACTIVE_URI_ATTRS.has(localAttr))) {
      if (hasActiveUriScheme(rawValue)) {
        return {
          ok: false,
          code: "SVG_ACTIVE_CONTENT",
          message: `Blocked active URI in SVG attribute "${rawName}"`,
          details: { attribute: rawName },
        };
      }
    }

    if (hasValue && SMIL_VALUE_ATTRS.has(localAttr)) {
      // Decode entities BEFORE splitting SMIL `;`-delimited value lists so
      // `&#x6a;` semicolons are not mistaken for SMIL list separators.
      const parts = decodeEntities(rawValue).split(";");
      for (const part of parts) {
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

  const isXmlns = attrLower === "xmlns" || attrLower.startsWith("xmlns:");
  if (
    rejectExternalReferences &&
    hasValue &&
    !isXmlns &&
    (EXTERNAL_URI_ATTRS.has(attrLower) || EXTERNAL_URI_ATTRS.has(localAttr))
  ) {
    if (hasExternalUriScheme(rawValue)) {
      return {
        ok: false,
        code: "SVG_EXTERNAL_REFERENCE",
        message: `Blocked external reference in SVG attribute "${rawName}"`,
        details: { attribute: rawName },
      };
    }
  }

  if (hasValue && localAttr === "style") {
    const cssVerdict = scanCss(rawValue, policy, true);
    if (cssVerdict !== undefined) return cssVerdict;
  } else if (hasValue && !isXmlns && (rawValue.includes("(") || rawValue.includes("&") || rawValue.includes("\\"))) {
    const cssVerdict = scanCss(rawValue, policy, false);
    if (cssVerdict !== undefined) return cssVerdict;
  }

  return undefined;
}

/** Skip `<! ... >` declaration honouring quotes and `[...]` subsets. */
function skipBangDeclaration(text: string, start: number): number {
  let i = start + 2;
  let depth = 0;
  let quote = 0;
  while (i < text.length) {
    const ch = text.charCodeAt(i);
    if (quote !== 0) {
      if (ch === quote) quote = 0;
    } else if (ch === 0x22 || ch === 0x27) {
      quote = ch;
    } else if (ch === 0x5b /* [ */) {
      depth++;
    } else if (ch === 0x5d /* ] */) {
      if (depth > 0) depth--;
    } else if (ch === 0x3e /* > */ && depth === 0) {
      return i + 1;
    }
    i++;
  }
  throw new MalformedError("Unterminated declaration in SVG", { offset: start });
}

/** Parse attributes inside `text[start..limit)` or up to `>` / `/>`. */
function parseAttributesAndCheck(
  text: string,
  start: number,
  policy: ResolvedPolicy,
  stopAtQuestionClose = false,
): { next: number; selfClosing: boolean; rejection?: InspectorResult } {
  const len = text.length;
  const attrLoop = new LoopGuard(MAX_ATTRS_PER_TAG, "SVG attribute");
  let i = start;

  for (;;) {
    while (i < len && isXmlSpace(text.charCodeAt(i))) i++;
    if (i >= len) throw new MalformedError("Unterminated tag in SVG");

    if (stopAtQuestionClose) {
      if (text.charCodeAt(i) === 0x3f /* ? */ && i + 1 < len && text.charCodeAt(i + 1) === 0x3e /* > */) {
        return { next: i + 2, selfClosing: true };
      }
    } else {
      if (text.charCodeAt(i) === 0x3e /* > */) {
        return { next: i + 1, selfClosing: false };
      }
      if (text.charCodeAt(i) === 0x2f /* / */ && i + 1 < len && text.charCodeAt(i + 1) === 0x3e /* > */) {
        return { next: i + 2, selfClosing: true };
      }
    }

    const attrStart = i;
    if (!isNameStart(text.charCodeAt(i))) {
      throw new MalformedError("Unexpected character while parsing SVG attributes", { offset: i });
    }
    i++;
    while (i < len && isNameChar(text.charCodeAt(i))) i++;
    const attrName = text.slice(attrStart, i);

    while (i < len && isXmlSpace(text.charCodeAt(i))) i++;
    let attrValue = "";
    let hasValue = false;

    if (i < len && text.charCodeAt(i) === 0x3d /* = */) {
      hasValue = true;
      i++;
      while (i < len && isXmlSpace(text.charCodeAt(i))) i++;
      if (i >= len) throw new MalformedError("Missing attribute value in SVG", { attribute: attrName });

      const q = text.charCodeAt(i);
      if (q === 0x22 /* " */ || q === 0x27 /* ' */) {
        i++;
        const valStart = i;
        const closeQuote = text.indexOf(q === 0x22 ? '"' : "'", i);
        if (closeQuote < 0) {
          throw new MalformedError("Unterminated quoted attribute value in SVG", { attribute: attrName });
        }
        attrValue = text.slice(valStart, closeQuote);
        i = closeQuote + 1;
      } else {
        const valStart = i;
        while (i < len) {
          const c = text.charCodeAt(i);
          if (isXmlSpace(c) || c === 0x3e /* > */ || c === 0x3c /* < */) break;
          if (
            !stopAtQuestionClose &&
            c === 0x2f /* / */ &&
            i + 1 < len &&
            text.charCodeAt(i + 1) === 0x3e /* > */
          ) {
            break;
          }
          if (
            stopAtQuestionClose &&
            c === 0x3f /* ? */ &&
            i + 1 < len &&
            text.charCodeAt(i + 1) === 0x3e /* > */
          ) {
            break;
          }
          i++;
        }
        if (i === valStart) {
          throw new MalformedError("Empty unquoted attribute value in SVG", { attribute: attrName });
        }
        attrValue = text.slice(valStart, i);
      }
    }

    const rejection = checkAttribute(attrName, attrValue, hasValue, policy);
    if (rejection !== undefined) {
      return { next: i, selfClosing: false, rejection };
    }

    attrLoop.step(attrStart, i);
  }
}

export function inspectSvg(bytes: Uint8Array, policy: ResolvedPolicy): InspectorResult {
  let text: string;
  try {
    text = utf8Fatal.decode(bytes);
  } catch {
    throw new MalformedError("SVG contains invalid UTF-8 sequences");
  }

  if (text.charCodeAt(0) === 0xfeff) {
    text = text.slice(1);
  }
  if (text.includes("\0")) {
    throw new MalformedError("SVG contains null bytes");
  }

  const len = text.length;
  const loop = new LoopGuard(MAX_SVG_TOKENS, "SVG token");
  let i = 0;
  let sawSvgRoot = false;
  let styleDepth = 0;

  while (i < len) {
    const lt = text.indexOf("<", i);
    if (lt < 0) {
      if (styleDepth > 0) {
        const cssRejection = scanCss(text.slice(i), policy, true);
        if (cssRejection !== undefined) return cssRejection;
      }
      break;
    }

    if (lt > i && styleDepth > 0) {
      const cssRejection = scanCss(text.slice(i, lt), policy, true);
      if (cssRejection !== undefined) return cssRejection;
    }

    const tokenStart = i;
    let next: number;

    if (text.startsWith("<!--", lt)) {
      const end = text.indexOf("-->", lt + 4);
      if (end < 0) throw new MalformedError("Unterminated XML comment in SVG", { offset: lt });
      next = end + 3;
    } else if (text.slice(lt, lt + 9).toUpperCase() === "<![CDATA[") {
      const end = text.indexOf("]]>", lt + 9);
      if (end < 0) throw new MalformedError("Unterminated CDATA section in SVG", { offset: lt });
      if (styleDepth > 0) {
        const cssRejection = scanCss(text.slice(lt + 9, end), policy, true);
        if (cssRejection !== undefined) return cssRejection;
      }
      next = end + 3;
    } else if (text.startsWith("<!", lt)) {
      const head = text.slice(lt + 2, lt + 10).toLowerCase();
      const isDoctype =
        head.startsWith("doctype") &&
        (lt + 9 >= len || isXmlSpace(text.charCodeAt(lt + 9)) || text[lt + 9] === "[" || text[lt + 9] === ">");
      const isEntity =
        head.startsWith("entity") &&
        (lt + 8 >= len || isXmlSpace(text.charCodeAt(lt + 8)) || text[lt + 8] === "%" || text[lt + 8] === ">");

      if (policy.svg.rejectDtd && (isDoctype || isEntity)) {
        return {
          ok: false,
          code: "SVG_DTD_DISALLOWED",
          message: isEntity ? "SVG <!ENTITY> declarations are disallowed" : "SVG <!DOCTYPE> declarations are disallowed",
        };
      }
      next = skipBangDeclaration(text, lt);
    } else if (text.startsWith("<?", lt)) {
      const end = text.indexOf("?>", lt + 2);
      if (end < 0) throw new MalformedError("Unterminated processing instruction in SVG", { offset: lt });
      let p = lt + 2;
      while (p < end && isNameChar(text.charCodeAt(p))) p++;
      const target = text.slice(lt + 2, p).toLowerCase();
      if (target === "xml-stylesheet") {
        const parsed = parseAttributesAndCheck(text, p, policy, true);
        if (parsed.rejection !== undefined) return parsed.rejection;
      }
      next = end + 2;
    } else if (text.startsWith("</", lt)) {
      let p = lt + 2;
      if (p >= len || !isNameStart(text.charCodeAt(p))) {
        throw new MalformedError("Malformed closing tag in SVG", { offset: lt });
      }
      p++;
      while (p < len && isNameChar(text.charCodeAt(p))) p++;
      const closeName = localNameOf(text.slice(lt + 2, p).toLowerCase());
      while (p < len && isXmlSpace(text.charCodeAt(p))) p++;
      if (p >= len || text.charCodeAt(p) !== 0x3e /* > */) {
        throw new MalformedError("Unterminated closing tag in SVG", { offset: lt });
      }
      if (closeName === "style" && styleDepth > 0) styleDepth--;
      next = p + 1;
    } else {
      let p = lt + 1;
      if (p >= len || !isNameStart(text.charCodeAt(p))) {
        throw new MalformedError("Malformed element tag in SVG", { offset: lt });
      }
      p++;
      while (p < len && isNameChar(text.charCodeAt(p))) p++;
      const rawTag = text.slice(lt + 1, p);
      const tagLower = rawTag.toLowerCase();
      const localTag = localNameOf(tagLower);

      if (!sawSvgRoot) {
        if (localTag !== "svg") {
          throw new MalformedError(`Expected <svg> root element, found <${rawTag}>`);
        }
        sawSvgRoot = true;
      }

      if (policy.svg.rejectActiveContent && BLOCKED_ACTIVE_ELEMENTS.has(localTag)) {
        return {
          ok: false,
          code: "SVG_ACTIVE_CONTENT",
          message: `Blocked active SVG element <${rawTag}>`,
          details: { element: localTag },
        };
      }

      const parsed = parseAttributesAndCheck(text, p, policy, false);
      if (parsed.rejection !== undefined) return parsed.rejection;
      if (localTag === "style" && !parsed.selfClosing) styleDepth++;
      next = parsed.next;
    }

    loop.step(tokenStart, next);
    i = next;
  }

  if (!sawSvgRoot) {
    throw new MalformedError("SVG document has no <svg> root element");
  }
  if (styleDepth > 0) {
    throw new MalformedError("Unclosed <style> element in SVG");
  }

  return { ok: true, meta: {} };
}
