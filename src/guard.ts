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
 * Format inspectors, keyed by detected MIME. A detected type without an
 * inspector is rejected (fail closed).
 */
const INSPECTORS: Readonly<RowInspectors> = Object.freeze({
  "image/png": inspectPng,
  "image/jpeg": inspectJpeg,
  "image/webp": inspectWebp,
  "image/gif": inspectGif,
  "application/zip": inspectZip,
  "image/svg+xml": inspectSvg,
  "application/pdf": inspectPdf,
});

type RowInspectors = Record<AllowedMime, Inspector>;

// ---------------------------------------------------------------------------
// Policy validation
// ---------------------------------------------------------------------------

function fail(message: string): never {
  throw new RangeError(`createGuard: ${message}`);
}

function optObject(value: unknown, name: string): Record<string, unknown> {
  if (value === undefined) return {};
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError(`createGuard: ${name} must be an object`);
  }
  return value as Record<string, unknown>;
}

function optBool(value: unknown, name: string, fallback: boolean): boolean {
  if (value === undefined) return fallback;
  if (typeof value !== "boolean") throw new TypeError(`createGuard: ${name} must be a boolean`);
  return value;
}

function optPositive(value: unknown, name: string, fallback: number, integer = false): number {
  if (value === undefined) return fallback;
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    fail(`${name} must be a finite number > 0`);
  }
  if (integer && !Number.isInteger(value)) fail(`${name} must be an integer`);
  return value;
}

export function resolvePolicy(policy: GuardPolicy): ResolvedPolicy {
  if (policy === null || typeof policy !== "object") {
    throw new TypeError("createGuard: policy must be an object");
  }

  const { maxBytes } = policy;
  if (typeof maxBytes !== "number" || Number.isNaN(maxBytes) || maxBytes <= 0) {
    fail("maxBytes must be > 0");
  }
  if (!Number.isFinite(maxBytes)) fail("maxBytes must be finite");

  const minBytes = policy.minBytes ?? DEFAULTS.minBytes;
  if (typeof minBytes !== "number" || !Number.isFinite(minBytes) || minBytes < 0) {
    fail("minBytes must be a finite number >= 0");
  }
  if (minBytes > maxBytes) fail("minBytes must be <= maxBytes");

  if (!Array.isArray(policy.allow) || policy.allow.length === 0) {
    fail("allow must be a non-empty array of MIME types");
  }
  const allow = new Set<AllowedMime>();
  for (const mime of policy.allow as unknown[]) {
    if (typeof mime !== "string" || !(ALL_MIMES as readonly string[]).includes(mime)) {
      fail(`unsupported MIME type in allow: ${String(mime)}`);
    }
    allow.add(mime as AllowedMime);
  }

  const fn = optObject(policy.filename, "filename");
  const img = optObject(policy.image, "image");
  const zip = optObject(policy.zip, "zip");
  const svg = optObject(policy.svg, "svg");
  const pdf = optObject(policy.pdf, "pdf");

  return Object.freeze({
    maxBytes,
    minBytes,
    allow,
    strictMimeMatch: optBool(policy.strictMimeMatch, "strictMimeMatch", DEFAULTS.strictMimeMatch),
    strictExtensionMatch: optBool(
      policy.strictExtensionMatch,
      "strictExtensionMatch",
      DEFAULTS.strictExtensionMatch,
    ),
    filename: Object.freeze({
      blockDoubleExtensions: optBool(
        fn["blockDoubleExtensions"],
        "filename.blockDoubleExtensions",
        DEFAULTS.filename.blockDoubleExtensions,
      ),
      maxLength: optPositive(fn["maxLength"], "filename.maxLength", DEFAULTS.filename.maxLength, true),
    }),
    image: Object.freeze({
      maxWidth: optPositive(img["maxWidth"], "image.maxWidth", DEFAULTS.image.maxWidth),
      maxHeight: optPositive(img["maxHeight"], "image.maxHeight", DEFAULTS.image.maxHeight),
      maxPixels: optPositive(img["maxPixels"], "image.maxPixels", DEFAULTS.image.maxPixels),
      rejectTrailingData: optBool(
        img["rejectTrailingData"],
        "image.rejectTrailingData",
        DEFAULTS.image.rejectTrailingData,
      ),
    }),
    zip: Object.freeze({
      maxEntries: optPositive(zip["maxEntries"], "zip.maxEntries", DEFAULTS.zip.maxEntries, true),
      maxUncompressedBytes: optPositive(
        zip["maxUncompressedBytes"],
        "zip.maxUncompressedBytes",
        DEFAULTS.zip.maxUncompressedBytes,
      ),
      maxCompressionRatio: optPositive(
        zip["maxCompressionRatio"],
        "zip.maxCompressionRatio",
        DEFAULTS.zip.maxCompressionRatio,
      ),
      blockPathTraversal: optBool(
        zip["blockPathTraversal"],
        "zip.blockPathTraversal",
        DEFAULTS.zip.blockPathTraversal,
      ),
      blockEncrypted: optBool(zip["blockEncrypted"], "zip.blockEncrypted", DEFAULTS.zip.blockEncrypted),
      blockNestedArchives: optBool(
        zip["blockNestedArchives"],
        "zip.blockNestedArchives",
        DEFAULTS.zip.blockNestedArchives,
      ),
    }),
    svg: Object.freeze({
      rejectActiveContent: optBool(
        svg["rejectActiveContent"],
        "svg.rejectActiveContent",
        DEFAULTS.svg.rejectActiveContent,
      ),
      rejectExternalReferences: optBool(
        svg["rejectExternalReferences"],
        "svg.rejectExternalReferences",
        DEFAULTS.svg.rejectExternalReferences,
      ),
      rejectDtd: optBool(svg["rejectDtd"], "svg.rejectDtd", DEFAULTS.svg.rejectDtd),
    }),
    pdf: Object.freeze({
      rejectActiveContent: optBool(
        pdf["rejectActiveContent"],
        "pdf.rejectActiveContent",
        DEFAULTS.pdf.rejectActiveContent,
      ),
    }),
  });
}

// ---------------------------------------------------------------------------
// Pipeline helpers
// ---------------------------------------------------------------------------

function reject(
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

function sizeGate(size: number, policy: ResolvedPolicy): GuardRejection | undefined {
  if (size === 0) return reject("EMPTY_FILE", "File is empty");
  if (size < policy.minBytes) {
    return reject("FILE_TOO_SMALL", `File is smaller than ${policy.minBytes} bytes`, undefined, {
      size,
      minBytes: policy.minBytes,
    });
  }
  if (size > policy.maxBytes) {
    return reject("FILE_TOO_LARGE", `File exceeds ${policy.maxBytes} bytes`, undefined, {
      size,
      maxBytes: policy.maxBytes,
    });
  }
  return undefined;
}

const MIME_ALIASES: Readonly<Record<string, AllowedMime>> = Object.freeze({
  "image/jpg": "image/jpeg",
  "image/pjpeg": "image/jpeg",
  "application/x-zip-compressed": "application/zip",
  "application/x-zip": "application/zip",
});

/** Lowercase, strip `;params`, trim, and resolve well-known aliases. */
export function normalizeMime(value: string): string {
  const semi = value.indexOf(";");
  const base = (semi >= 0 ? value.slice(0, semi) : value).trim().toLowerCase();
  return MIME_ALIASES[base] ?? base;
}

function runInspector(inspector: Inspector, bytes: Uint8Array, policy: ResolvedPolicy): InspectorResult {
  try {
    return inspector(bytes, policy);
  } catch (err) {
    if (err instanceof MalformedError) {
      return err.details === undefined
        ? { ok: false, code: "MALFORMED_FILE", message: err.message }
        : { ok: false, code: "MALFORMED_FILE", message: err.message, details: err.details };
    }
    // Any unexpected failure on untrusted input fails closed.
    return {
      ok: false,
      code: "MALFORMED_FILE",
      message: "File could not be parsed safely",
      details: { error: err instanceof Error ? err.name : typeof err },
    };
  }
}

function inspectBytes(
  bytes: Uint8Array,
  context: InspectContext | undefined,
  policy: ResolvedPolicy,
): GuardVerdict {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError("inspect: bytes must be a Uint8Array (or Node Buffer)");
  }

  // 2. Byte size gate
  const size = bytes.byteLength;
  const sizeRejection = sizeGate(size, policy);
  if (sizeRejection) return sizeRejection;

  // 3. Filename hygiene
  let safeFilename: string | undefined;
  let fileExtension: string | undefined;
  if (context?.filename !== undefined) {
    const check = checkFilename(context.filename, policy.filename);
    if (!check.ok) return reject("UNSAFE_FILENAME", check.reason, undefined, check.details);
    safeFilename = check.safeFilename;
    fileExtension = check.extension;
  }

  // 4. Magic-byte sniffing
  const detectedMime = sniff(bytes);
  if (detectedMime === undefined) {
    return reject("UNSUPPORTED_TYPE", "File type is not recognised or not supported");
  }

  // 5. Allowlist & consistency
  if (!policy.allow.has(detectedMime)) {
    return reject("DISALLOWED_MIME", `Detected type ${detectedMime} is not allowed`, detectedMime);
  }

  const declared = context?.declaredMime;
  if (policy.strictMimeMatch && declared !== undefined) {
    if (typeof declared !== "string") {
      return reject("MIME_MISMATCH", "Declared MIME type must be a string", detectedMime);
    }
    const normalized = normalizeMime(declared);
    if (normalized !== "" && normalized !== detectedMime) {
      return reject(
        "MIME_MISMATCH",
        `Declared MIME type ${normalized} does not match detected ${detectedMime}`,
        detectedMime,
        { declaredMime: normalized },
      );
    }
  }

  const canonical = MIME_EXTENSIONS[detectedMime];
  if (policy.strictExtensionMatch && fileExtension !== undefined && !canonical.includes(fileExtension)) {
    return reject(
      "EXTENSION_MISMATCH",
      `File extension .${fileExtension} does not match detected ${detectedMime}`,
      detectedMime,
      { extension: fileExtension, expected: [...canonical] },
    );
  }

  // 6. Format inspector
  const inspector = INSPECTORS[detectedMime];
  if (inspector === undefined) {
    return reject("UNSUPPORTED_TYPE", `No inspector available for ${detectedMime}`, detectedMime);
  }
  const result = runInspector(inspector, bytes, policy);
  if (!result.ok) return reject(result.code, result.message, detectedMime, result.details);

  const extension =
    fileExtension !== undefined && canonical.includes(fileExtension)
      ? fileExtension
      : (canonical[0] as string);

  const verdict: GuardAcceptance = {
    ok: true,
    detectedMime,
    extension,
    size,
    meta: result.meta,
    warnings: result.warnings ?? [],
  };
  if (safeFilename !== undefined) verdict.safeFilename = safeFilename;
  return verdict;
}

// ---------------------------------------------------------------------------
// Blob handling
// ---------------------------------------------------------------------------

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

function contextFromBlob(blob: Blob, context: InspectContext | undefined): InspectContext {
  const out: InspectContext = {};
  const name = (blob as { name?: unknown }).name;
  const filename = context?.filename ?? (typeof name === "string" && name !== "" ? name : undefined);
  if (filename !== undefined) out.filename = filename;
  const type = blob.type;
  const declaredMime = context?.declaredMime ?? (typeof type === "string" && type !== "" ? type : undefined);
  if (declaredMime !== undefined) out.declaredMime = declaredMime;
  return out;
}

async function inspectBlobImpl(
  blob: Blob,
  context: InspectContext | undefined,
  policy: ResolvedPolicy,
): Promise<GuardVerdict> {
  assertBlobLike(blob);
  // 1. Pre-read size check: never load an oversized blob into memory.
  const sizeRejection = sizeGate(blob.size, policy);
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
  const resolved = resolvePolicy(policy);
  return Object.freeze({
    inspect: (bytes: Uint8Array, context?: InspectContext): GuardVerdict =>
      inspectBytes(bytes, context, resolved),
    inspectBlob: (blob: Blob, context?: InspectContext): Promise<GuardVerdict> =>
      inspectBlobImpl(blob, context, resolved),
  });
}
