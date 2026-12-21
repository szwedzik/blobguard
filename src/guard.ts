/**
 * `createGuard()` — the fail-closed pipeline orchestrator.
 *
 * Order:
 *   1. pre-read size check (`inspectBlob` only)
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
import { resolvePolicy } from "./policy.js";
import { detectSuspectedType, sniff } from "./sniff.js";
import {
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

export { resolvePolicy };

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

/**
 * Well-known non-canonical MIME aliases normalized before strict MIME comparison.
 * A `Map` so untrusted keys such as `"__proto__"` or `"constructor"` never hit prototype members.
 */
const MIME_ALIASES: ReadonlyMap<string, AllowedMime> = new Map<string, AllowedMime>([
  ["image/jpg", "image/jpeg"],
  ["image/pjpeg", "image/jpeg"],
  ["application/x-zip-compressed", "application/zip"],
  ["application/x-zip", "application/zip"],
]);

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
      { size, minBytes: policy.minBytes },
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
 * Enforce `strictMimeMatch` between an untrusted declared MIME and the detected MIME type.
 *
 * @param declaredMime - Untrusted declared MIME value from upload context.
 * @param detectedMime - Sniffed MIME type from magic bytes.
 * @param policy - Resolved guard policy.
 * @returns A `MIME_MISMATCH` rejection when inconsistent, otherwise `undefined`.
 */
function checkDeclaredMime(
  declaredMime: unknown,
  detectedMime: AllowedMime,
  policy: ResolvedPolicy,
): GuardRejection | undefined {
  if (!policy.strictMimeMatch || declaredMime === undefined) return undefined;
  if (typeof declaredMime !== "string") {
    return createRejection("MIME_MISMATCH", "Declared MIME type must be a string", detectedMime);
  }
  const normalized = normalizeMime(declaredMime);
  if (declaredMime.trim() !== "" && normalized !== detectedMime) {
    return createRejection(
      "MIME_MISMATCH",
      `Declared MIME type ${normalized} does not match detected ${detectedMime}`,
      detectedMime,
      { declaredMime: normalized },
    );
  }
  return undefined;
}

/**
 * Resolve the canonical output extension and enforce `strictExtensionMatch`.
 *
 * @param filenameExtension - Lowercased extension extracted from `context.filename`.
 * @param detectedMime - Sniffed MIME type.
 * @param canonicalExtensions - Canonical extensions registered for `detectedMime`.
 * @param policy - Resolved guard policy.
 * @returns Either `{ extension }` or `{ rejection }`.
 */
function resolveExtension(
  filenameExtension: string | undefined,
  detectedMime: AllowedMime,
  canonicalExtensions: readonly string[],
  policy: ResolvedPolicy,
): { extension: string; rejection?: undefined } | { rejection: GuardRejection } {
  if (
    policy.strictExtensionMatch &&
    filenameExtension !== undefined &&
    !canonicalExtensions.includes(filenameExtension)
  ) {
    return {
      rejection: createRejection(
        "EXTENSION_MISMATCH",
        `File extension .${filenameExtension} does not match detected ${detectedMime}`,
        detectedMime,
        { extension: filenameExtension, expected: [...canonicalExtensions] },
      ),
    };
  }
  const extension =
    filenameExtension !== undefined && canonicalExtensions.includes(filenameExtension)
      ? filenameExtension
      : (canonicalExtensions[0] as string);
  return { extension };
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

  const size = bytes.byteLength;
  const sizeRejection = checkSizeLimits(size, policy);
  if (sizeRejection) return sizeRejection;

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

  const detectedMime = sniff(bytes);
  if (detectedMime === undefined) {
    const suspected = detectSuspectedType(bytes);
    return createRejection(
      "UNSUPPORTED_TYPE",
      "File type is not recognised or not supported",
      undefined,
      suspected !== undefined ? { suspected } : undefined,
    );
  }
  if (!policy.allow.has(detectedMime)) {
    return createRejection(
      "DISALLOWED_MIME",
      `Detected type ${detectedMime} is not allowed`,
      detectedMime,
    );
  }

  const mimeRejection = checkDeclaredMime(context?.declaredMime, detectedMime, policy);
  if (mimeRejection !== undefined) return mimeRejection;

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

  const extResult = resolveExtension(filenameExtension, detectedMime, canonicalExtensions, policy);
  if (extResult.rejection !== undefined) return extResult.rejection;

  const inspectorResult = runInspector(inspector, bytes, policy);
  if (!inspectorResult.ok) {
    return createRejection(
      inspectorResult.code,
      inspectorResult.message,
      detectedMime,
      inspectorResult.details,
    );
  }

  const verdict: GuardAcceptance = {
    ok: true,
    detectedMime,
    extension: extResult.extension,
    size,
    meta: inspectorResult.meta,
    warnings: inspectorResult.warnings ?? [],
  };
  if (safeFilename !== undefined) verdict.safeFilename = safeFilename;
  return verdict;
}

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
  const sizeRejection = checkSizeLimits(blob.size, policy);
  if (sizeRejection) return sizeRejection;

  const effectiveContext = contextFromBlob(blob, context);
  const buffer = await blob.arrayBuffer();
  return inspectBytes(new Uint8Array(buffer), effectiveContext, policy);
}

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
