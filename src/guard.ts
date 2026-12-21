/**
 * `createGuard()` — the fail-closed pipeline orchestrator.
 *
 * Order (SPEC §5):
 *   1. pre-read size check (inspectBlob only)
 *   2. byte size gate
 *   3. filename hygiene
 *   4. magic-byte sniffing
 *   5. allowlist + declared MIME + extension consistency
 *   6. format inspector
 *
 * Runtime-agnostic.
 */

import { MalformedError } from "./bytes.js";
import { checkFilename } from "./filename.js";
import { inspectGif } from "./inspectors/gif.js";
import { inspectJpeg } from "./inspectors/jpeg.js";
import { inspectPdf } from "./inspectors/pdf.js";
import { inspectPng } from "./inspectors/png.js";
import { inspectSvg } from "./inspectors/svg.js";
import { inspectWebp } from "./inspectors/webp.js";
import { inspectZip } from "./inspectors/zip.js";
import { sniff } from "./sniff.js";
import {
  ALL_MIMES,
  DEFAULTS,
  MIME_EXTENSIONS,
  type AllowedMime,
  type GuardAcceptance,
  type GuardPolicy,
  type GuardRejection,
  type GuardVerdict,
  type InspectContext,
  type Inspector,
  type InspectorResult,
  type RejectionCode,
  type ResolvedPolicy,
  type UploadGuard,
} from "./types.js";

/**
 * Format inspectors keyed by detected MIME type; any missing entry fails closed.
 * A `Map` so lookups never reach `Object.prototype` members.
 */
const INSPECTORS: ReadonlyMap<AllowedMime, Inspector> = new Map<AllowedMime, Inspector>([
  ["image/png", inspectPng],
  ["image/jpeg", inspectJpeg],
  ["image/webp", inspectWebp],
  ["image/gif", inspectGif],
  ["application/zip", inspectZip],
  ["image/svg+xml", inspectSvg],
  ["application/pdf", inspectPdf],
]);

// ---------------------------------------------------------------------------
// Policy validation
// ---------------------------------------------------------------------------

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
  if (!Number.isFinite(maxBytes)) {
    throwPolicyRangeError("maxBytes must be finite");
  }

  const minBytes = policy.minBytes ?? DEFAULTS.minBytes;
  if (typeof minBytes !== "number" || !Number.isFinite(minBytes) || minBytes < 0) {
    throwPolicyRangeError("minBytes must be a finite number >= 0");
  }
  if (minBytes > maxBytes) {
    throwPolicyRangeError("minBytes must be <= maxBytes");
  }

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

  const filenameSection = readOptionalObject(policy.filename, "filename");
  const imageSection = readOptionalObject(policy.image, "image");
  const zipSection = readOptionalObject(policy.zip, "zip");
  const svgSection = readOptionalObject(policy.svg, "svg");
  const pdfSection = readOptionalObject(policy.pdf, "pdf");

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
    filename: Object.freeze({
      blockDoubleExtensions: readOptionalBoolean(
        filenameSection["blockDoubleExtensions"],
        "filename.blockDoubleExtensions",
        DEFAULTS.filename.blockDoubleExtensions,
      ),
      maxLength: readOptionalPositiveNumber(
        filenameSection["maxLength"],
        "filename.maxLength",
        DEFAULTS.filename.maxLength,
        true,
      ),
    }),
    image: Object.freeze({
      maxWidth: readOptionalPositiveNumber(
        imageSection["maxWidth"],
        "image.maxWidth",
        DEFAULTS.image.maxWidth,
      ),
      maxHeight: readOptionalPositiveNumber(
        imageSection["maxHeight"],
        "image.maxHeight",
        DEFAULTS.image.maxHeight,
      ),
      maxPixels: readOptionalPositiveNumber(
        imageSection["maxPixels"],
        "image.maxPixels",
        DEFAULTS.image.maxPixels,
      ),
      rejectTrailingData: readOptionalBoolean(
        imageSection["rejectTrailingData"],
        "image.rejectTrailingData",
        DEFAULTS.image.rejectTrailingData,
      ),
    }),
    zip: Object.freeze({
      maxEntries: readOptionalPositiveNumber(
        zipSection["maxEntries"],
        "zip.maxEntries",
        DEFAULTS.zip.maxEntries,
        true,
      ),
      maxUncompressedBytes: readOptionalPositiveNumber(
        zipSection["maxUncompressedBytes"],
        "zip.maxUncompressedBytes",
        DEFAULTS.zip.maxUncompressedBytes,
      ),
      maxCompressionRatio: readOptionalPositiveNumber(
        zipSection["maxCompressionRatio"],
        "zip.maxCompressionRatio",
        DEFAULTS.zip.maxCompressionRatio,
      ),
      blockPathTraversal: readOptionalBoolean(
        zipSection["blockPathTraversal"],
        "zip.blockPathTraversal",
        DEFAULTS.zip.blockPathTraversal,
      ),
      blockEncrypted: readOptionalBoolean(
        zipSection["blockEncrypted"],
        "zip.blockEncrypted",
        DEFAULTS.zip.blockEncrypted,
      ),
      blockNestedArchives: readOptionalBoolean(
        zipSection["blockNestedArchives"],
        "zip.blockNestedArchives",
        DEFAULTS.zip.blockNestedArchives,
      ),
    }),
    svg: Object.freeze({
      rejectActiveContent: readOptionalBoolean(
        svgSection["rejectActiveContent"],
        "svg.rejectActiveContent",
        DEFAULTS.svg.rejectActiveContent,
      ),
      rejectExternalReferences: readOptionalBoolean(
        svgSection["rejectExternalReferences"],
        "svg.rejectExternalReferences",
        DEFAULTS.svg.rejectExternalReferences,
      ),
      rejectDtd: readOptionalBoolean(
        svgSection["rejectDtd"],
        "svg.rejectDtd",
        DEFAULTS.svg.rejectDtd,
      ),
    }),
    pdf: Object.freeze({
      rejectActiveContent: readOptionalBoolean(
        pdfSection["rejectActiveContent"],
        "pdf.rejectActiveContent",
        DEFAULTS.pdf.rejectActiveContent,
      ),
    }),
  });
}

// ---------------------------------------------------------------------------
// Pipeline helpers
// ---------------------------------------------------------------------------

/**
 * Construct a {@link GuardRejection} verdict omitting undefined optional properties.
 *
 * @param code - Machine-readable rejection code.
 * @param message - Human-readable rejection reason.
 * @param detectedMime - Sniffed MIME type when rejection happens after sniffing.
 * @param details - Optional structured diagnostic payload.
 * @returns A structured rejection verdict.
 */
function createRejection(
  code: RejectionCode,
  message: string,
  detectedMime?: AllowedMime,
  details?: Record<string, unknown>,
): GuardRejection {
  const verdict: GuardRejection = { ok: false, code, message };
  if (detectedMime !== undefined) verdict.detectedMime = detectedMime;
  if (details !== undefined) verdict.details = details;
  return verdict;
}

/**
 * Enforce the `EMPTY_FILE`, `minBytes`, and `maxBytes` gates against a byte length.
 *
 * @param size - Byte length to check.
 * @param policy - Resolved guard policy containing `minBytes` and `maxBytes`.
 * @returns A {@link GuardRejection} if `size` violates a limit, otherwise `undefined`.
 */
function checkSizeLimits(size: number, policy: ResolvedPolicy): GuardRejection | undefined {
  if (size === 0) return createRejection("EMPTY_FILE", "File is empty");
  if (size < policy.minBytes) {
    return createRejection(
      "FILE_TOO_SMALL",
      `File is smaller than ${policy.minBytes} bytes`,
      undefined,
      {
        size,
        minBytes: policy.minBytes,
      },
    );
  }
  if (size > policy.maxBytes) {
    return createRejection("FILE_TOO_LARGE", `File exceeds ${policy.maxBytes} bytes`, undefined, {
      size,
      maxBytes: policy.maxBytes,
    });
  }
  return undefined;
}

/**
 * Well-known non-canonical MIME aliases normalized before strict MIME comparison.
 * A `Map` so untrusted keys such as `"__proto__"` or `"constructor"` never resolve to prototype members.
 */
const MIME_ALIASES: ReadonlyMap<string, AllowedMime> = new Map<string, AllowedMime>([
  ["image/jpg", "image/jpeg"],
  ["image/pjpeg", "image/jpeg"],
  ["application/x-zip-compressed", "application/zip"],
  ["application/x-zip", "application/zip"],
]);

/**
 * Normalize a declared MIME string by stripping `;params`, trimming, lowercasing, and mapping aliases.
 *
 * @param value - Raw declared MIME string (for example from a `Content-Type` header).
 * @returns The normalized MIME type string.
 */
export function normalizeMime(value: string): string {
  const semicolonIndex = value.indexOf(";");
  const baseMime = (semicolonIndex >= 0 ? value.slice(0, semicolonIndex) : value)
    .trim()
    .toLowerCase();
  return MIME_ALIASES.get(baseMime) ?? baseMime;
}

/**
 * Execute a format inspector and convert thrown errors into fail-closed `MALFORMED_FILE` results.
 *
 * @param inspector - Format-specific inspector function to invoke.
 * @param bytes - Untrusted raw bytes to validate.
 * @param policy - Resolved guard policy.
 * @returns The inspector's structured result.
 */
function runInspector(
  inspector: Inspector,
  bytes: Uint8Array,
  policy: ResolvedPolicy,
): InspectorResult {
  try {
    return inspector(bytes, policy);
  } catch (error) {
    if (error instanceof MalformedError) {
      return error.details === undefined
        ? { ok: false, code: "MALFORMED_FILE", message: error.message }
        : { ok: false, code: "MALFORMED_FILE", message: error.message, details: error.details };
    }
    // Any unexpected failure on untrusted input fails closed.
    return {
      ok: false,
      code: "MALFORMED_FILE",
      message: "File could not be parsed safely",
      details: { error: error instanceof Error ? error.name : typeof error },
    };
  }
}

/**
 * Run the synchronous upload validation pipeline over raw bytes.
 *
 * @param bytes - Untrusted raw byte buffer (`Uint8Array` or Node `Buffer`).
 * @param context - Optional untrusted filename and declared MIME metadata.
 * @param policy - Resolved guard policy.
 * @returns A structured {@link GuardVerdict}.
 * @throws {TypeError} If `bytes` is not a `Uint8Array`.
 */
function inspectBytes(
  bytes: Uint8Array,
  context: InspectContext | undefined,
  policy: ResolvedPolicy,
): GuardVerdict {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("inspect: bytes must be a Uint8Array (or Node Buffer)");
  }

  // Stage 2: Byte size gate
  const size = bytes.byteLength;
  const sizeRejection = checkSizeLimits(size, policy);
  if (sizeRejection) return sizeRejection;

  // Stage 3: Filename hygiene
  let safeFilename: string | undefined;
  let filenameExtension: string | undefined;
  if (context?.filename !== undefined) {
    const filenameCheck = checkFilename(context.filename, policy.filename);
    if (!filenameCheck.ok) {
      return createRejection(
        "UNSAFE_FILENAME",
        filenameCheck.reason,
        undefined,
        filenameCheck.details,
      );
    }
    safeFilename = filenameCheck.safeFilename;
    filenameExtension = filenameCheck.extension;
  }

  // Stage 4: Magic-byte sniffing
  const detectedMime = sniff(bytes);
  if (detectedMime === undefined) {
    return createRejection("UNSUPPORTED_TYPE", "File type is not recognised or not supported");
  }

  // Stage 5: Allowlist, declared MIME, and extension consistency
  if (!policy.allow.has(detectedMime)) {
    return createRejection(
      "DISALLOWED_MIME",
      `Detected type ${detectedMime} is not allowed`,
      detectedMime,
    );
  }

  const declaredMime = context?.declaredMime;
  if (policy.strictMimeMatch && declaredMime !== undefined) {
    if (typeof declaredMime !== "string") {
      return createRejection("MIME_MISMATCH", "Declared MIME type must be a string", detectedMime);
    }
    const normalizedDeclaredMime = normalizeMime(declaredMime);
    // An empty declaration means "not declared"; a non-empty one with no base type
    // (e.g. "; charset=utf-8") is a mismatch.
    const declaresNothing = declaredMime.trim() === "";
    if (!declaresNothing && normalizedDeclaredMime !== detectedMime) {
      return createRejection(
        "MIME_MISMATCH",
        `Declared MIME type ${normalizedDeclaredMime} does not match detected ${detectedMime}`,
        detectedMime,
        { declaredMime: normalizedDeclaredMime },
      );
    }
  }

  // Own-property lookup only; a missing entry fails closed.
  const canonicalExtensions = Object.hasOwn(MIME_EXTENSIONS, detectedMime)
    ? MIME_EXTENSIONS[detectedMime]
    : undefined;
  const inspector = INSPECTORS.get(detectedMime);
  if (canonicalExtensions === undefined || inspector === undefined) {
    return createRejection(
      "UNSUPPORTED_TYPE",
      `No inspector available for ${detectedMime}`,
      detectedMime,
    );
  }
  if (
    policy.strictExtensionMatch &&
    filenameExtension !== undefined &&
    !canonicalExtensions.includes(filenameExtension)
  ) {
    return createRejection(
      "EXTENSION_MISMATCH",
      `File extension .${filenameExtension} does not match detected ${detectedMime}`,
      detectedMime,
      { extension: filenameExtension, expected: [...canonicalExtensions] },
    );
  }

  // Stage 6: Format inspector
  const inspectorResult = runInspector(inspector, bytes, policy);
  if (!inspectorResult.ok) {
    return createRejection(
      inspectorResult.code,
      inspectorResult.message,
      detectedMime,
      inspectorResult.details,
    );
  }

  const extension =
    filenameExtension !== undefined && canonicalExtensions.includes(filenameExtension)
      ? filenameExtension
      : (canonicalExtensions[0] as string);

  const verdict: GuardAcceptance = {
    ok: true,
    detectedMime,
    extension,
    size,
    meta: inspectorResult.meta,
    warnings: inspectorResult.warnings ?? [],
  };
  if (safeFilename !== undefined) verdict.safeFilename = safeFilename;
  return verdict;
}

// ---------------------------------------------------------------------------
// Blob handling
// ---------------------------------------------------------------------------

/**
 * Verify that an unknown value satisfies the minimal `Blob` contract used by `inspectBlob`.
 *
 * @param blob - Candidate `Blob` or `File` value to validate.
 * @throws {TypeError} If `blob` lacks a safe non-negative integer `size` or an `arrayBuffer` method.
 */
function assertBlobLike(blob: unknown): asserts blob is Blob {
  if (
    blob === null ||
    typeof blob !== "object" ||
    typeof (blob as Blob).arrayBuffer !== "function" ||
    typeof (blob as Blob).size !== "number" ||
    !Number.isSafeInteger((blob as Blob).size) ||
    (blob as Blob).size < 0
  ) {
    throw new TypeError("inspectBlob: expected a Blob or File");
  }
}

/**
 * Merge explicit inspection context with fallback `File.name` and `Blob.type` metadata.
 *
 * @param blob - Input `Blob` or `File` instance.
 * @param context - Optional caller-supplied context that overrides `Blob`/`File` fields.
 * @returns Effective context passed into {@link inspectBytes}.
 */
function contextFromBlob(blob: Blob, context: InspectContext | undefined): InspectContext {
  const effectiveContext: InspectContext = {};
  const blobName = (blob as { name?: unknown }).name;
  const filename =
    context?.filename ?? (typeof blobName === "string" && blobName !== "" ? blobName : undefined);
  if (filename !== undefined) effectiveContext.filename = filename;
  const blobType = blob.type;
  const declaredMime =
    context?.declaredMime ??
    (typeof blobType === "string" && blobType !== "" ? blobType : undefined);
  if (declaredMime !== undefined) effectiveContext.declaredMime = declaredMime;
  return effectiveContext;
}

/**
 * Asynchronously inspect a `Blob` or `File`, enforcing size limits before reading bytes.
 *
 * @param blob - Untrusted `Blob` or `File` instance.
 * @param context - Optional metadata overriding `File.name` and `File.type`.
 * @param policy - Resolved guard policy.
 * @returns A promise resolving to a structured {@link GuardVerdict}.
 * @throws {TypeError} If `blob` is not a valid `Blob`-like object.
 */
async function inspectBlobInternal(
  blob: Blob,
  context: InspectContext | undefined,
  policy: ResolvedPolicy,
): Promise<GuardVerdict> {
  assertBlobLike(blob);
  // Stage 1: Pre-read size check so oversized blobs are never allocated into memory.
  const sizeRejection = checkSizeLimits(blob.size, policy);
  if (sizeRejection) return sizeRejection;

  const effectiveContext = contextFromBlob(blob, context);
  const buffer = await blob.arrayBuffer();
  // inspectBytes re-applies the byte size gate, so a lying `size` cannot bypass limits.
  return inspectBytes(new Uint8Array(buffer), effectiveContext, policy);
}

// ---------------------------------------------------------------------------
// Public factory
// ---------------------------------------------------------------------------

/**
 * Create an immutable, reusable upload validator configured with `policy`.
 *
 * Policy limits are validated eagerly at creation time. Every inspection runs in
 * fail-closed order:
 * 1. Pre-read size gate (`inspectBlob` only)
 * 2. Byte size gate (`EMPTY_FILE`, `FILE_TOO_SMALL`, `FILE_TOO_LARGE`)
 * 3. Filename hygiene (`UNSAFE_FILENAME`)
 * 4. Magic-byte sniffing (`UNSUPPORTED_TYPE`)
 * 5. Allowlist, declared MIME, and extension consistency
 * 6. Format-specific structural & security inspector
 *
 * @param policy - Size limits, MIME allowlist, and optional per-format rules.
 * @returns An immutable {@link UploadGuard} with `inspect` and `inspectBlob`.
 * @throws {RangeError} If `maxBytes <= 0`, `minBytes < 0`, `minBytes > maxBytes`,
 *   non-finite limits are passed, `allow` is empty, or `allow` contains an unsupported MIME type.
 * @throws {TypeError} If `policy`, a policy section, or a boolean option has an invalid type.
 *
 * @example
 * ```ts
 * import { createGuard } from "blobguard";
 *
 * const guard = createGuard({
 *   maxBytes: 5 * 1024 * 1024,
 *   allow: ["image/png", "image/jpeg", "image/webp"],
 *   image: { maxPixels: 12_000_000, rejectTrailingData: true },
 * });
 *
 * const verdict = guard.inspect(bytes, {
 *   filename: "avatar.png",
 *   declaredMime: "image/png",
 * });
 * if (verdict.ok) {
 *   console.log(verdict.detectedMime, verdict.meta.width, verdict.meta.height);
 * } else {
 *   console.warn(verdict.code, verdict.message);
 * }
 * ```
 *
 * @see https://szwedzik.github.io/blobguard-docs/reference/api
 * @see https://szwedzik.github.io/blobguard-docs/guide/pipeline
 */
export function createGuard(policy: GuardPolicy): UploadGuard {
  const resolvedPolicy = resolvePolicy(policy);
  return Object.freeze({
    inspect: (bytes: Uint8Array, context?: InspectContext): GuardVerdict =>
      inspectBytes(bytes, context, resolvedPolicy),
    inspectBlob: (blob: Blob, context?: InspectContext): Promise<GuardVerdict> =>
      inspectBlobInternal(blob, context, resolvedPolicy),
  });
}
