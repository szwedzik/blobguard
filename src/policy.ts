/**
 * Eager policy validation and freezing for `createGuard()`.
 *
 * Invalid limits or option types throw `RangeError` / `TypeError` immediately at guard creation
 * time instead of failing silently at upload time.
 */

import {
  ALL_MIMES,
  DEFAULTS,
  type AllowedMime,
  type GuardPolicy,
  type ResolvedPolicy,
} from "./types.js";

/**
 * Throw a `RangeError` prefixed with `createGuard:` for invalid policy limits.
 *
 * @param message - Description of the violated policy constraint.
 * @returns Never returns.
 * @throws {RangeError} Always thrown with the formatted message.
 */
function throwPolicyRangeError(message: string): never {
  throw new RangeError(`createGuard: ${message}`);
}

/**
 * Read an optional policy section object, defaulting to an empty object when omitted.
 *
 * @param value - Raw section value from user policy.
 * @param name - Policy section name used in error messages.
 * @returns The validated object record.
 * @throws {TypeError} If `value` is defined and not a plain non-array object.
 */
function readOptionalObject(value: unknown, name: string): Record<string, unknown> {
  if (value === undefined) return {};
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError(`createGuard: ${name} must be an object`);
  }
  return value as Record<string, unknown>;
}

/**
 * Read an optional boolean policy option, falling back when `undefined`.
 *
 * @param value - Raw option value from user policy.
 * @param name - Dotted policy option path used in error messages.
 * @param fallback - Default boolean value when `value` is `undefined`.
 * @returns The resolved boolean value.
 * @throws {TypeError} If `value` is defined and not a boolean.
 */
function readOptionalBoolean(value: unknown, name: string, fallback: boolean): boolean {
  if (value === undefined) return fallback;
  if (typeof value !== "boolean") {
    throw new TypeError(`createGuard: ${name} must be a boolean`);
  }
  return value;
}

/**
 * Read an optional positive finite numeric policy option, falling back when `undefined`.
 *
 * @param value - Raw option value from user policy.
 * @param name - Dotted policy option path used in error messages.
 * @param fallback - Default numeric value when `value` is `undefined`.
 * @param requireInteger - When `true`, also require `Number.isInteger(value)`.
 * @returns The validated positive numeric value.
 * @throws {RangeError} If `value` is non-finite, `<= 0`, or non-integer when required.
 */
function readOptionalPositiveNumber(
  value: unknown,
  name: string,
  fallback: number,
  requireInteger = false,
): number {
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    throwPolicyRangeError(`${name} must be a finite number > 0`);
  }
  if (requireInteger && !Number.isInteger(value)) {
    throwPolicyRangeError(`${name} must be an integer`);
  }
  return value;
}

/**
 * Validate and freeze the `filename` policy section.
 *
 * @param rawSection - Raw `policy.filename` value.
 * @returns Frozen filename policy with defaults applied.
 */
function resolveFilenamePolicy(rawSection: unknown): ResolvedPolicy["filename"] {
  const section = readOptionalObject(rawSection, "filename");
  return Object.freeze({
    blockDoubleExtensions: readOptionalBoolean(
      section["blockDoubleExtensions"],
      "filename.blockDoubleExtensions",
      DEFAULTS.filename.blockDoubleExtensions,
    ),
    maxLength: readOptionalPositiveNumber(
      section["maxLength"],
      "filename.maxLength",
      DEFAULTS.filename.maxLength,
      true,
    ),
  });
}

/**
 * Validate and freeze the `image` policy section.
 *
 * @param rawSection - Raw `policy.image` value.
 * @returns Frozen image policy with defaults applied.
 */
function resolveImagePolicy(rawSection: unknown): ResolvedPolicy["image"] {
  const section = readOptionalObject(rawSection, "image");
  return Object.freeze({
    maxWidth: readOptionalPositiveNumber(
      section["maxWidth"],
      "image.maxWidth",
      DEFAULTS.image.maxWidth,
    ),
    maxHeight: readOptionalPositiveNumber(
      section["maxHeight"],
      "image.maxHeight",
      DEFAULTS.image.maxHeight,
    ),
    maxPixels: readOptionalPositiveNumber(
      section["maxPixels"],
      "image.maxPixels",
      DEFAULTS.image.maxPixels,
    ),
    rejectTrailingData: readOptionalBoolean(
      section["rejectTrailingData"],
      "image.rejectTrailingData",
      DEFAULTS.image.rejectTrailingData,
    ),
  });
}

/**
 * Validate and freeze the `zip` policy section.
 *
 * @param rawSection - Raw `policy.zip` value.
 * @returns Frozen ZIP policy with defaults applied.
 */
function resolveZipPolicy(rawSection: unknown): ResolvedPolicy["zip"] {
  const section = readOptionalObject(rawSection, "zip");
  return Object.freeze({
    maxEntries: readOptionalPositiveNumber(
      section["maxEntries"],
      "zip.maxEntries",
      DEFAULTS.zip.maxEntries,
      true,
    ),
    maxUncompressedBytes: readOptionalPositiveNumber(
      section["maxUncompressedBytes"],
      "zip.maxUncompressedBytes",
      DEFAULTS.zip.maxUncompressedBytes,
    ),
    maxCompressionRatio: readOptionalPositiveNumber(
      section["maxCompressionRatio"],
      "zip.maxCompressionRatio",
      DEFAULTS.zip.maxCompressionRatio,
    ),
    blockPathTraversal: readOptionalBoolean(
      section["blockPathTraversal"],
      "zip.blockPathTraversal",
      DEFAULTS.zip.blockPathTraversal,
    ),
    blockEncrypted: readOptionalBoolean(
      section["blockEncrypted"],
      "zip.blockEncrypted",
      DEFAULTS.zip.blockEncrypted,
    ),
    blockNestedArchives: readOptionalBoolean(
      section["blockNestedArchives"],
      "zip.blockNestedArchives",
      DEFAULTS.zip.blockNestedArchives,
    ),
  });
}

/**
 * Validate and freeze the `svg` policy section.
 *
 * @param rawSection - Raw `policy.svg` value.
 * @returns Frozen SVG policy with defaults applied.
 */
function resolveSvgPolicy(rawSection: unknown): ResolvedPolicy["svg"] {
  const section = readOptionalObject(rawSection, "svg");
  return Object.freeze({
    rejectActiveContent: readOptionalBoolean(
      section["rejectActiveContent"],
      "svg.rejectActiveContent",
      DEFAULTS.svg.rejectActiveContent,
    ),
    rejectExternalReferences: readOptionalBoolean(
      section["rejectExternalReferences"],
      "svg.rejectExternalReferences",
      DEFAULTS.svg.rejectExternalReferences,
    ),
    rejectDtd: readOptionalBoolean(section["rejectDtd"], "svg.rejectDtd", DEFAULTS.svg.rejectDtd),
  });
}

/**
 * Validate and freeze the `pdf` policy section.
 *
 * @param rawSection - Raw `policy.pdf` value.
 * @returns Frozen PDF policy with defaults applied.
 */
function resolvePdfPolicy(rawSection: unknown): ResolvedPolicy["pdf"] {
  const section = readOptionalObject(rawSection, "pdf");
  return Object.freeze({
    rejectActiveContent: readOptionalBoolean(
      section["rejectActiveContent"],
      "pdf.rejectActiveContent",
      DEFAULTS.pdf.rejectActiveContent,
    ),
  });
}

/**
 * Validate and freeze a user-supplied {@link GuardPolicy} with all defaults applied.
 *
 * @param policy - Raw policy configuration passed to `createGuard`.
 * @returns A deeply frozen {@link ResolvedPolicy} ready for concurrent reuse.
 * @throws {TypeError} If `policy`, a policy section, or a boolean option has an invalid type.
 * @throws {RangeError} If any numeric limit or the `allow` list violates constraints.
 */
export function resolvePolicy(policy: GuardPolicy): ResolvedPolicy {
  if (policy === null || typeof policy !== "object") {
    throw new TypeError("createGuard: policy must be an object");
  }

  const { maxBytes } = policy;
  if (typeof maxBytes !== "number" || Number.isNaN(maxBytes) || maxBytes <= 0) {
    throwPolicyRangeError("maxBytes must be > 0");
  }
  if (!Number.isFinite(maxBytes)) throwPolicyRangeError("maxBytes must be finite");

  const minBytes = policy.minBytes ?? DEFAULTS.minBytes;
  if (typeof minBytes !== "number" || !Number.isFinite(minBytes) || minBytes < 0) {
    throwPolicyRangeError("minBytes must be a finite number >= 0");
  }
  if (minBytes > maxBytes) throwPolicyRangeError("minBytes must be <= maxBytes");

  if (!Array.isArray(policy.allow) || policy.allow.length === 0) {
    throwPolicyRangeError("allow must be a non-empty array of MIME types");
  }
  const allow = new Set<AllowedMime>();
  for (const mime of policy.allow as unknown[]) {
    if (typeof mime !== "string" || !(ALL_MIMES as readonly string[]).includes(mime)) {
      throwPolicyRangeError(`unsupported MIME type in allow: ${String(mime)}`);
    }
    allow.add(mime as AllowedMime);
  }

  return Object.freeze({
    maxBytes,
    minBytes,
    allow,
    strictMimeMatch: readOptionalBoolean(
      policy.strictMimeMatch,
      "strictMimeMatch",
      DEFAULTS.strictMimeMatch,
    ),
    strictExtensionMatch: readOptionalBoolean(
      policy.strictExtensionMatch,
      "strictExtensionMatch",
      DEFAULTS.strictExtensionMatch,
    ),
    filename: resolveFilenamePolicy(policy.filename),
    image: resolveImagePolicy(policy.image),
    zip: resolveZipPolicy(policy.zip),
    svg: resolveSvgPolicy(policy.svg),
    pdf: resolvePdfPolicy(policy.pdf),
  });
}
