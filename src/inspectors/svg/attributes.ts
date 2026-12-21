/**
 * SVG attribute parsing and policy checks (event handlers, XSLT namespace/stylesheets,
 * active and external URIs, SMIL lists, and inline CSS).
 */

import { LoopGuard, MalformedError } from "../../bytes.js";
import type { InspectorResult, ResolvedPolicy } from "../../types.js";
import { scanCss } from "./css.js";
import {
  decodeEntities,
  isNameChar,
  isNameStart,
  isXmlSpace,
  localNameOf,
  trimControlAndSpace,
} from "./entities.js";
import {
  ACTIVE_URI_ATTRS,
  EXTERNAL_URI_ATTRS,
  SMIL_VALUE_ATTRS,
  compactUriForScheme,
  isActiveDecodedUri,
  isExternalDecodedUri,
  uriCandidatesOf,
} from "./uri.js";

const MAX_ATTRS_PER_TAG = 2048;

const CHAR_DOUBLE_QUOTE = 0x22;
const CHAR_SINGLE_QUOTE = 0x27;
const CHAR_SLASH = 0x2f;
const CHAR_LESS_THAN = 0x3c;
const CHAR_EQUALS = 0x3d;
const CHAR_GREATER_THAN = 0x3e;
const CHAR_QUESTION = 0x3f;
const XML_PI_CLOSE_LENGTH = 2; // "?>".length

/**
 * The only `<?xml-stylesheet?>` type accepted. Browsers run an XSLT transform for several
 * other types (`text/xsl`, `text/xml`, `application/xhtml+xml`, ...), so anything else is rejected.
 */
const CSS_STYLESHEET_TYPE = "text/css";
/** XSLT namespace; declaring it enables simplified stylesheets on any element. */
const XSLT_NAMESPACE_URI = "http://www.w3.org/1999/XSL/Transform";

/**
 * Enforce value-based active-content rules (XSLT namespace, `attributeName`, active URIs, SMIL values).
 *
 * @param rawName - Original attribute name preserving case.
 * @param lowerAttrName - Lowercased attribute name.
 * @param localAttrName - Lowercased unqualified local name.
 * @param isXmlNamespaceAttr - Whether the attribute is `xmlns` or `xmlns:*`.
 * @param decodedValue - Entity-decoded attribute value.
 * @returns A `SVG_ACTIVE_CONTENT` rejection if disallowed, otherwise `undefined`.
 */
function checkActiveAttributeValue(
  rawName: string,
  lowerAttrName: string,
  localAttrName: string,
  isXmlNamespaceAttr: boolean,
  decodedValue: string,
): InspectorResult | undefined {
  if (isXmlNamespaceAttr && trimControlAndSpace(decodedValue) === XSLT_NAMESPACE_URI) {
    return {
      ok: false,
      code: "SVG_ACTIVE_CONTENT",
      message: `Blocked XSLT namespace declaration "${rawName}"`,
      details: { attribute: rawName },
    };
  }
  if (localAttrName === "attributename") {
    const targetAttr = trimControlAndSpace(decodedValue).toLowerCase();
    if (localNameOf(targetAttr).startsWith("on") || targetAttr.startsWith("on")) {
      return {
        ok: false,
        code: "SVG_ACTIVE_CONTENT",
        message: `Blocked SVG animation targeting event attribute "${targetAttr}"`,
        details: { attribute: rawName, target: targetAttr },
      };
    }
  }
  if (ACTIVE_URI_ATTRS.has(lowerAttrName) || ACTIVE_URI_ATTRS.has(localAttrName)) {
    if (isActiveDecodedUri(decodedValue)) {
      return {
        ok: false,
        code: "SVG_ACTIVE_CONTENT",
        message: `Blocked active URI in SVG attribute "${rawName}"`,
        details: { attribute: rawName },
      };
    }
  }
  if (SMIL_VALUE_ATTRS.has(localAttrName)) {
    for (const part of decodedValue.split(";")) {
      if (isActiveDecodedUri(part)) {
        return {
          ok: false,
          code: "SVG_ACTIVE_CONTENT",
          message: `Blocked active URI in SVG SMIL attribute "${rawName}"`,
          details: { attribute: rawName },
        };
      }
    }
  }
  return undefined;
}

/**
 * Enforce external-reference rules on URI-bearing and SMIL attributes.
 *
 * @param rawName - Original attribute name preserving case.
 * @param localAttrName - Lowercased unqualified local name.
 * @param decodedValue - Entity-decoded attribute value.
 * @returns A `SVG_EXTERNAL_REFERENCE` rejection if disallowed, otherwise `undefined`.
 */
function checkExternalAttributeValue(
  rawName: string,
  localAttrName: string,
  decodedValue: string,
): InspectorResult | undefined {
  for (const candidate of uriCandidatesOf(localAttrName, decodedValue)) {
    if (isExternalDecodedUri(candidate)) {
      return {
        ok: false,
        code: "SVG_EXTERNAL_REFERENCE",
        message: `Blocked external reference in SVG attribute "${rawName}"`,
        details: { attribute: rawName },
      };
    }
  }
  return undefined;
}

/**
 * Validate a single parsed SVG element or processing-instruction attribute against policy rules.
 *
 * Skips entity decoding and closure allocation for benign attributes (such as `d`, `fill`, `stroke`).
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
  const { rejectActiveContent, rejectExternalReferences } = policy.svg;
  if (!rejectActiveContent && !rejectExternalReferences) return undefined;

  const lowerAttrName = rawName.toLowerCase();
  const localAttrName = localNameOf(lowerAttrName);
  if (rejectActiveContent && (lowerAttrName.startsWith("on") || localAttrName.startsWith("on"))) {
    return {
      ok: false,
      code: "SVG_ACTIVE_CONTENT",
      message: `Blocked SVG event handler attribute "${rawName}"`,
      details: { attribute: rawName },
    };
  }
  if (!hasValue) return undefined;

  const isXmlNamespaceAttr = lowerAttrName === "xmlns" || lowerAttrName.startsWith("xmlns:");
  const needsActiveValue =
    rejectActiveContent &&
    (isXmlNamespaceAttr ||
      localAttrName === "attributename" ||
      ACTIVE_URI_ATTRS.has(lowerAttrName) ||
      ACTIVE_URI_ATTRS.has(localAttrName) ||
      SMIL_VALUE_ATTRS.has(localAttrName));
  const needsExternalValue =
    rejectExternalReferences &&
    !isXmlNamespaceAttr &&
    (EXTERNAL_URI_ATTRS.has(lowerAttrName) ||
      EXTERNAL_URI_ATTRS.has(localAttrName) ||
      SMIL_VALUE_ATTRS.has(localAttrName));
  const isStyleAttr = localAttrName === "style";
  const needsInlineCssScan =
    !isStyleAttr &&
    !isXmlNamespaceAttr &&
    (rawValue.includes("(") || rawValue.includes("&") || rawValue.includes("\\"));

  if (!needsActiveValue && !needsExternalValue && !isStyleAttr && !needsInlineCssScan) {
    return undefined;
  }

  const decodedValue = decodeEntities(rawValue);
  if (needsActiveValue) {
    const activeRejection = checkActiveAttributeValue(
      rawName,
      lowerAttrName,
      localAttrName,
      isXmlNamespaceAttr,
      decodedValue,
    );
    if (activeRejection !== undefined) return activeRejection;
  }
  if (needsExternalValue) {
    const externalRejection = checkExternalAttributeValue(rawName, localAttrName, decodedValue);
    if (externalRejection !== undefined) return externalRejection;
  }
  if (isStyleAttr) return scanCss(decodedValue, policy, true);
  if (needsInlineCssScan) return scanCss(decodedValue, policy, false);
  return undefined;
}

/**
 * Read a quoted or unquoted attribute value starting after `=`.
 *
 * @param text - Decoded SVG document string.
 * @param startOffset - Offset immediately after the `=` character.
 * @param attributeName - Attribute name included in malformed-value errors.
 * @param stopAtQuestionClose - When `true`, treat `?>` as terminating an unquoted value.
 * @returns The extracted raw attribute value and the offset immediately after it.
 * @throws {MalformedError} If the value is missing, empty when unquoted, or unterminated.
 */
function readAttributeValue(
  text: string,
  startOffset: number,
  attributeName: string,
  stopAtQuestionClose: boolean,
): { value: string; next: number } {
  const textLength = text.length;
  let cursor = startOffset;
  while (cursor < textLength && isXmlSpace(text.charCodeAt(cursor))) cursor++;
  if (cursor >= textLength) {
    throw new MalformedError("Missing attribute value in SVG", { attribute: attributeName });
  }

  const quoteCharCode = text.charCodeAt(cursor);
  if (quoteCharCode === CHAR_DOUBLE_QUOTE || quoteCharCode === CHAR_SINGLE_QUOTE) {
    cursor++;
    const closingQuoteIndex = text.indexOf(quoteCharCode === CHAR_DOUBLE_QUOTE ? '"' : "'", cursor);
    if (closingQuoteIndex < 0) {
      throw new MalformedError("Unterminated quoted attribute value in SVG", {
        attribute: attributeName,
      });
    }
    return { value: text.slice(cursor, closingQuoteIndex), next: closingQuoteIndex + 1 };
  }

  const valueStartIndex = cursor;
  while (cursor < textLength) {
    const charCode = text.charCodeAt(cursor);
    if (isXmlSpace(charCode) || charCode === CHAR_GREATER_THAN || charCode === CHAR_LESS_THAN) {
      break;
    }
    const nextCharCode = text.charCodeAt(cursor + 1);
    const endsTag =
      !stopAtQuestionClose && charCode === CHAR_SLASH && nextCharCode === CHAR_GREATER_THAN;
    const endsPi =
      stopAtQuestionClose && charCode === CHAR_QUESTION && nextCharCode === CHAR_GREATER_THAN;
    if (endsTag || endsPi) break;
    cursor++;
  }
  if (cursor === valueStartIndex) {
    throw new MalformedError("Empty unquoted attribute value in SVG", { attribute: attributeName });
  }
  return { value: text.slice(valueStartIndex, cursor), next: cursor };
}

/**
 * Detect the closing delimiter (`>`, `/>`, or `?>`) at `cursor`.
 *
 * @param text - Decoded SVG document string.
 * @param cursor - Current scanner offset.
 * @param stopAtQuestionClose - When `true`, look for `?>` instead of `>` or `/>`.
 * @returns Next offset and `selfClosing` flag if at the end of the tag/PI, otherwise `undefined`.
 */
function readTagClosingDelimiter(
  text: string,
  cursor: number,
  stopAtQuestionClose: boolean,
): { next: number; selfClosing: boolean } | undefined {
  const charCode = text.charCodeAt(cursor);
  const nextCharCode = text.charCodeAt(cursor + 1);
  if (stopAtQuestionClose) {
    if (charCode === CHAR_QUESTION && nextCharCode === CHAR_GREATER_THAN) {
      return { next: cursor + XML_PI_CLOSE_LENGTH, selfClosing: true };
    }
    return undefined;
  }
  if (charCode === CHAR_GREATER_THAN) return { next: cursor + 1, selfClosing: false };
  if (charCode === CHAR_SLASH && nextCharCode === CHAR_GREATER_THAN) {
    return { next: cursor + 2, selfClosing: true };
  }
  return undefined;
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
 * @throws {MalformedError} If the tag or attribute is malformed, or a PI repeats an attribute.
 */
export function parseAttributesAndCheck(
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

    const closing = readTagClosingDelimiter(text, cursor, stopAtQuestionClose);
    if (closing !== undefined) return closing;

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
      const parsedValue = readAttributeValue(text, cursor + 1, attributeName, stopAtQuestionClose);
      attributeValue = parsedValue.value;
      cursor = parsedValue.next;
    }

    if (attributeSink !== undefined) {
      const sinkKey = attributeName.toLowerCase();
      if (attributeSink.has(sinkKey)) {
        throw new MalformedError("Duplicate pseudo-attribute in SVG processing instruction", {
          attribute: attributeName,
        });
      }
      attributeSink.set(sinkKey, attributeValue);
    }
    const rejection = checkAttribute(attributeName, attributeValue, hasValue, policy);
    if (rejection !== undefined) return { next: cursor, selfClosing: false, rejection };

    attributeLoop.step(attrStartOffset, cursor);
  }
}

/**
 * Reject `<?xml-stylesheet?>` instructions that are not plain CSS or load a `data:` stylesheet.
 *
 * @param pseudoAttributes - Parsed pseudo-attributes of the instruction (lowercased names).
 * @returns A rejection result if the stylesheet is active content, otherwise `undefined`.
 */
export function checkStylesheetInstruction(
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
