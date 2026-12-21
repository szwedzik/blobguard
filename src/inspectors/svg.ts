/**
 * SVG inspector: fatal UTF-8 decode + linear XML/HTML token scanner.
 *
 * Supporting helpers live in `./svg/entities.ts`, `./svg/uri.ts`, `./svg/css.ts`,
 * and `./svg/attributes.ts`.
 *
 * Security invariants:
 * - Zero backtracking regexes on untrusted file content.
 * - Every loop strictly advances its cursor and enforces a hard iteration cap.
 * - Fails closed (`MALFORMED_FILE`) on invalid UTF-8, null bytes, or truncated markup.
 */

import { LoopGuard, MalformedError } from "../bytes.js";
import type { InspectorResult, ResolvedPolicy } from "../types.js";
import { checkStylesheetInstruction, parseAttributesAndCheck } from "./svg/attributes.js";
import { scanCss } from "./svg/css.js";
import {
  decodeEntities,
  isNameChar,
  isNameStart,
  isXmlSpace,
  localNameOf,
} from "./svg/entities.js";

export { decodeEntities };

const MAX_SVG_TOKENS = 131_072;

const CHAR_DOUBLE_QUOTE = 0x22;
const CHAR_SINGLE_QUOTE = 0x27;
const CHAR_GREATER_THAN = 0x3e;
const CHAR_LEFT_BRACKET = 0x5b;
const CHAR_RIGHT_BRACKET = 0x5d;
const UNICODE_BOM = 0xfeff;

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

/**
 * Decode raw SVG bytes as strict UTF-8, strip a leading BOM, and reject null bytes.
 *
 * @param bytes - Untrusted SVG file bytes.
 * @returns Valid UTF-8 document text without a leading BOM.
 * @throws {MalformedError} If UTF-8 is invalid or the text contains a null byte.
 */
function decodeSvgText(bytes: Uint8Array): string {
  let text: string;
  try {
    text = utf8Fatal.decode(bytes);
  } catch {
    throw new MalformedError("SVG contains invalid UTF-8 sequences");
  }
  if (text.charCodeAt(0) === UNICODE_BOM) text = text.slice(1);
  if (text.includes("\0")) throw new MalformedError("SVG contains null bytes");
  return text;
}

/**
 * Skip a `<! ... >` markup declaration starting at `startOffset`, honoring quotes and `[...]`.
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
 * Parse and validate an XML comment (`<!-- ... -->`), rejecting HTML/XML differential forms.
 *
 * @param text - Decoded SVG document string.
 * @param tagStartIndex - Offset of the leading `<` in `<!--`.
 * @returns The offset immediately after `-->`.
 * @throws {MalformedError} If the comment is unterminated or contains `--`, trailing `-`, `<!-->`, or `<!--->`.
 */
function parseCommentToken(text: string, tagStartIndex: number): number {
  const commentBodyStart = tagStartIndex + COMMENT_OPEN_LENGTH;
  const commentEndIndex = text.indexOf("-->", commentBodyStart);
  if (commentEndIndex < 0) {
    throw new MalformedError("Unterminated XML comment in SVG", { offset: tagStartIndex });
  }
  const commentBody = text.slice(commentBodyStart, commentEndIndex);
  if (
    commentBody.includes("--") ||
    commentBody.endsWith("-") ||
    commentBody.startsWith(">") ||
    commentBody.startsWith("->")
  ) {
    throw new MalformedError("Malformed XML comment in SVG", { offset: tagStartIndex });
  }
  return commentEndIndex + COMMENT_CLOSE_LENGTH;
}

/**
 * Parse a `<![CDATA[...]]>` section after the `<svg>` root element.
 *
 * @param text - Decoded SVG document string.
 * @param tagStartIndex - Offset of the leading `<`.
 * @param sawSvgRoot - Whether the `<svg>` root element has already been seen.
 * @returns Next offset and the raw CDATA body text (never entity-decoded).
 * @throws {MalformedError} If CDATA appears before `<svg>` or is unterminated.
 */
function parseCdataToken(
  text: string,
  tagStartIndex: number,
  sawSvgRoot: boolean,
): { next: number; body: string } {
  if (!sawSvgRoot) {
    throw new MalformedError("CDATA section before the <svg> root element", {
      offset: tagStartIndex,
    });
  }
  const cdataEndIndex = text.indexOf("]]>", tagStartIndex + CDATA_OPEN_LENGTH);
  if (cdataEndIndex < 0) {
    throw new MalformedError("Unterminated CDATA section in SVG", { offset: tagStartIndex });
  }
  return {
    next: cdataEndIndex + CDATA_CLOSE_LENGTH,
    body: text.slice(tagStartIndex + CDATA_OPEN_LENGTH, cdataEndIndex),
  };
}

/**
 * Parse a `<!...>` markup declaration (`DOCTYPE`, `ENTITY`, or fail-closed unknown declaration).
 *
 * @param text - Decoded SVG document string.
 * @param tagStartIndex - Offset of the leading `<`.
 * @param policy - Resolved guard policy.
 * @returns Next offset or a `SVG_DTD_DISALLOWED` rejection.
 * @throws {MalformedError} If the declaration is unsupported or unterminated.
 */
function parseBangToken(
  text: string,
  tagStartIndex: number,
  policy: ResolvedPolicy,
): { next: number; rejection?: InspectorResult } {
  const textLength = text.length;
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
      next: tagStartIndex,
      rejection: {
        ok: false,
        code: "SVG_DTD_DISALLOWED",
        message: isEntity
          ? "SVG <!ENTITY> declarations are disallowed"
          : "SVG <!DOCTYPE> declarations are disallowed",
      },
    };
  }
  if (!isDoctype && !isEntity) {
    throw new MalformedError("Unsupported markup declaration in SVG", { offset: tagStartIndex });
  }
  return { next: skipBangDeclaration(text, tagStartIndex) };
}

/**
 * Parse and validate an XML processing instruction (`<?target ...?>`).
 *
 * @param text - Decoded SVG document string.
 * @param tagStartIndex - Offset of the leading `<`.
 * @param policy - Resolved guard policy.
 * @returns Next offset or a rejection for unsafe `<?xml-stylesheet?>` instructions.
 * @throws {MalformedError} If the processing instruction is unterminated or contains `>`.
 */
function parseProcessingInstructionToken(
  text: string,
  tagStartIndex: number,
  policy: ResolvedPolicy,
): { next: number; rejection?: InspectorResult } {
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
    const parsedPi = parseAttributesAndCheck(text, nameEndIndex, policy, true, pseudoAttributes);
    if (parsedPi.rejection !== undefined) {
      return { next: parsedPi.next, rejection: parsedPi.rejection };
    }
    if (policy.svg.rejectActiveContent) {
      const stylesheetRejection = checkStylesheetInstruction(pseudoAttributes);
      if (stylesheetRejection !== undefined) {
        return { next: piEndIndex + XML_PI_CLOSE_LENGTH, rejection: stylesheetRejection };
      }
    }
  }
  return { next: piEndIndex + XML_PI_CLOSE_LENGTH };
}

/**
 * Parse a closing element tag (`</name>`).
 *
 * @param text - Decoded SVG document string.
 * @param tagStartIndex - Offset of the leading `<`.
 * @returns Next offset and the lowercased local element name.
 * @throws {MalformedError} If the closing tag is malformed or unterminated.
 */
function parseClosingTagToken(
  text: string,
  tagStartIndex: number,
): { next: number; localName: string } {
  const textLength = text.length;
  let scanIndex = tagStartIndex + CLOSING_TAG_OPEN_LENGTH;
  if (scanIndex >= textLength || !isNameStart(text.charCodeAt(scanIndex))) {
    throw new MalformedError("Malformed closing tag in SVG", { offset: tagStartIndex });
  }
  scanIndex++;
  while (scanIndex < textLength && isNameChar(text.charCodeAt(scanIndex))) scanIndex++;
  const localName = localNameOf(
    text.slice(tagStartIndex + CLOSING_TAG_OPEN_LENGTH, scanIndex).toLowerCase(),
  );
  while (scanIndex < textLength && isXmlSpace(text.charCodeAt(scanIndex))) scanIndex++;
  if (scanIndex >= textLength || text.charCodeAt(scanIndex) !== CHAR_GREATER_THAN) {
    throw new MalformedError("Unterminated closing tag in SVG", { offset: tagStartIndex });
  }
  return { next: scanIndex + 1, localName };
}

/**
 * Parse and validate an opening or self-closing element tag (`<name ...>` / `<name .../>`).
 *
 * @param text - Decoded SVG document string.
 * @param tagStartIndex - Offset of the leading `<`.
 * @param sawSvgRoot - Whether the `<svg>` root element has already been seen.
 * @param policy - Resolved guard policy.
 * @returns Next offset, local element name, self-closing flag, and optional rejection.
 * @throws {MalformedError} If the tag name is invalid or the first element is not `<svg>`.
 */
function parseOpeningTagToken(
  text: string,
  tagStartIndex: number,
  sawSvgRoot: boolean,
  policy: ResolvedPolicy,
): { next: number; localName: string; selfClosing: boolean; rejection?: InspectorResult } {
  const textLength = text.length;
  let scanIndex = tagStartIndex + 1;
  if (scanIndex >= textLength || !isNameStart(text.charCodeAt(scanIndex))) {
    throw new MalformedError("Malformed element tag in SVG", { offset: tagStartIndex });
  }
  scanIndex++;
  while (scanIndex < textLength && isNameChar(text.charCodeAt(scanIndex))) scanIndex++;
  const rawTagName = text.slice(tagStartIndex + 1, scanIndex);
  const localName = localNameOf(rawTagName.toLowerCase());

  if (!sawSvgRoot && localName !== "svg") {
    throw new MalformedError(`Expected <svg> root element, found <${rawTagName}>`);
  }
  if (policy.svg.rejectActiveContent && BLOCKED_ACTIVE_ELEMENTS.has(localName)) {
    return {
      next: scanIndex,
      localName,
      selfClosing: false,
      rejection: {
        ok: false,
        code: "SVG_ACTIVE_CONTENT",
        message: `Blocked active SVG element <${rawTagName}>`,
        details: { element: localName },
      },
    };
  }

  const parsedTag = parseAttributesAndCheck(text, scanIndex, policy, false);
  if (parsedTag.rejection !== undefined) {
    return { next: parsedTag.next, localName, selfClosing: false, rejection: parsedTag.rejection };
  }
  return { next: parsedTag.next, localName, selfClosing: parsedTag.selfClosing };
}

/**
 * Validate an SVG document with fatal UTF-8 decoding and a linear token/CSS security scan.
 *
 * @param bytes - Untrusted SVG file bytes.
 * @param policy - Resolved guard policy containing SVG security flags.
 * @returns `{ ok: true, meta: {} }` when safe, or a structured rejection result.
 * @throws {MalformedError} If UTF-8 is invalid, null bytes exist, markup is truncated, or `<svg>` root is missing.
 */
export function inspectSvg(bytes: Uint8Array, policy: ResolvedPolicy): InspectorResult {
  const text = decodeSvgText(bytes);
  const tokenLoop = new LoopGuard(MAX_SVG_TOKENS, "SVG token");
  let cursor = 0;
  let sawSvgRoot = false;
  let styleDepth = 0;
  let styleText = "";

  while (cursor < text.length) {
    const tagStartIndex = text.indexOf("<", cursor);
    if (tagStartIndex < 0) break;
    if (tagStartIndex > cursor && styleDepth > 0) {
      styleText += decodeEntities(text.slice(cursor, tagStartIndex));
    }

    let nextOffset: number;
    if (text.startsWith("<!--", tagStartIndex)) {
      nextOffset = parseCommentToken(text, tagStartIndex);
    } else if (text.startsWith("<![CDATA[", tagStartIndex)) {
      const cdata = parseCdataToken(text, tagStartIndex, sawSvgRoot);
      if (styleDepth > 0) styleText += cdata.body;
      nextOffset = cdata.next;
    } else if (text.startsWith("<!", tagStartIndex)) {
      const bang = parseBangToken(text, tagStartIndex, policy);
      if (bang.rejection !== undefined) return bang.rejection;
      nextOffset = bang.next;
    } else if (text.startsWith("<?", tagStartIndex)) {
      const pi = parseProcessingInstructionToken(text, tagStartIndex, policy);
      if (pi.rejection !== undefined) return pi.rejection;
      nextOffset = pi.next;
    } else if (text.startsWith("</", tagStartIndex)) {
      const closing = parseClosingTagToken(text, tagStartIndex);
      if (closing.localName === "style" && styleDepth > 0) {
        styleDepth--;
        if (styleDepth === 0) {
          const cssRejection = scanCss(styleText, policy, true);
          if (cssRejection !== undefined) return cssRejection;
          styleText = "";
        }
      }
      nextOffset = closing.next;
    } else {
      const opening = parseOpeningTagToken(text, tagStartIndex, sawSvgRoot, policy);
      if (opening.rejection !== undefined) return opening.rejection;
      sawSvgRoot = true;
      if (opening.localName === "style" && !opening.selfClosing) styleDepth++;
      nextOffset = opening.next;
    }

    tokenLoop.step(cursor, nextOffset);
    cursor = nextOffset;
  }

  if (!sawSvgRoot) throw new MalformedError("SVG document has no <svg> root element");
  if (styleDepth > 0) throw new MalformedError("Unclosed <style> element in SVG");
  return { ok: true, meta: {} };
}
