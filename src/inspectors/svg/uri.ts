/**
 * URI scheme normalization and classification for SVG attributes and CSS references.
 *
 * Security invariants:
 * - Zero regexes on untrusted input.
 * - Matches browser whitespace/control stripping before checking URI schemes.
 * - Allowlists inert raster `data:` images only (rejects `data:image/svg+xml`, HTML, XML, XSLT).
 */

import {
  ASCII_CASE_BIT,
  CHAR_COLON,
  CHAR_DIGIT_0,
  CHAR_DIGIT_9,
  CHAR_DOT,
  CHAR_HYPHEN,
  CHAR_LOWER_A,
  CHAR_LOWER_Z,
  CHAR_PLUS,
  CHAR_SPACE,
  CHAR_UPPER_A,
  CHAR_UPPER_Z,
  decodeEntities,
  splitOnXmlSpace,
} from "./entities.js";

const CHAR_SLASH = 0x2f;
const CHAR_BACKSLASH = 0x5c;
const MAX_COMPACT_SCHEME_LENGTH = 64;
const SCHEME_RELATIVE_PREFIX_LENGTH = 2; // "//".length

/** Attributes whose values are checked for active URI schemes. */
export const ACTIVE_URI_ATTRS: ReadonlySet<string> = new Set([
  "href",
  "xlink:href",
  "src",
  "action",
  "formaction",
]);

/** SMIL animation attributes that hold `;`-delimited target values. */
export const SMIL_VALUE_ATTRS: ReadonlySet<string> = new Set(["to", "from", "values", "by"]);

/** Attributes whose values are checked for external network references. */
export const EXTERNAL_URI_ATTRS: ReadonlySet<string> = new Set([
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
 * Strip ASCII control characters and whitespace (`<= 0x20`) and lowercase ASCII,
 * matching browser URI scheme normalization (defeats `java\t\nscript:`).
 *
 * @param decoded - Entity-decoded URI string.
 * @returns Compacted lowercase prefix capped at {@link MAX_COMPACT_SCHEME_LENGTH} characters.
 */
export function compactUriForScheme(decoded: string): string {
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
 * Detect active/executable URIs from an already entity-decoded value.
 *
 * @param decodedValue - Entity-decoded attribute or CSS URI value.
 * @returns `true` if the value resolves to an active URI, otherwise `false`.
 */
export function isActiveDecodedUri(decodedValue: string): boolean {
  const compactScheme = compactUriForScheme(decodedValue);
  if (compactScheme.startsWith("javascript:") || compactScheme.startsWith("vbscript:")) {
    return true;
  }
  return compactScheme.startsWith("data:") && !isInertDataUri(compactScheme);
}

/**
 * Detect references that leave the document from an already entity-decoded value.
 *
 * @param decodedValue - Entity-decoded attribute or CSS URI value.
 * @returns `true` if the value references an external resource, otherwise `false`.
 */
export function isExternalDecodedUri(decodedValue: string): boolean {
  const compactScheme = compactUriForScheme(decodedValue);
  if (isSchemeRelativeUri(compactScheme)) return true;
  return readUriScheme(compactScheme) !== undefined && !isInertDataUri(compactScheme);
}

/**
 * Detect active/executable URIs: `javascript:`, `vbscript:`, and every `data:` URI
 * except inert raster images (so `data:image/svg+xml`, `data:text/html`,
 * `data:application/xhtml+xml`, `data:text/xsl`, bare `data:,` … are all active).
 *
 * @param rawValue - Raw attribute or CSS URI value before entity decoding.
 * @returns `true` if the value resolves to an active URI, otherwise `false`.
 */
export function hasActiveUriScheme(rawValue: string): boolean {
  return isActiveDecodedUri(decodeEntities(rawValue));
}

/**
 * Detect references that leave the document: any URI with a scheme (`http:`, `https:`,
 * `file:`, `ftp:`, `ws:` …) other than an inert raster `data:` image, and any
 * scheme-relative `//host` reference.
 *
 * @param rawValue - Raw attribute or CSS URI value before entity decoding.
 * @returns `true` if the value references an external resource, otherwise `false`.
 */
export function hasExternalUriScheme(rawValue: string): boolean {
  return isExternalDecodedUri(decodeEntities(rawValue));
}

/**
 * List every URI an entity-decoded attribute value can make the browser fetch.
 *
 * @param localAttrName - Lowercased local attribute name.
 * @param decodedValue - Entity-decoded attribute value.
 * @returns `;`-separated SMIL values, the URL of each `srcset` candidate, each `ping`
 *   URL, or the whole value for single-URI attributes.
 */
export function uriCandidatesOf(localAttrName: string, decodedValue: string): string[] {
  if (SMIL_VALUE_ATTRS.has(localAttrName)) return decodedValue.split(";");
  if (localAttrName === "srcset") {
    return decodedValue.split(",").map((candidate) => splitOnXmlSpace(candidate)[0] ?? "");
  }
  if (localAttrName === "ping") return splitOnXmlSpace(decodedValue);
  return [decodedValue];
}
