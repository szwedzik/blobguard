/**
 * Public types and policy defaults for blobguard.
 *
 * This module is runtime-agnostic: it has no imports at all.
 */

export type AllowedMime =
  | "image/png"
  | "image/jpeg"
  | "image/webp"
  | "image/gif"
  | "application/zip"
  | "image/svg+xml"
  | "application/pdf";

export type RejectionCode =
  | "EMPTY_FILE"
  | "FILE_TOO_LARGE"
  | "FILE_TOO_SMALL"
  | "UNSUPPORTED_TYPE"
  | "DISALLOWED_MIME"
  | "MIME_MISMATCH"
  | "EXTENSION_MISMATCH"
  | "UNSAFE_FILENAME"
  | "MALFORMED_FILE"
  | "IMAGE_DIMENSIONS_EXCEEDED"
  | "IMAGE_PIXEL_FLOOD"
  | "TRAILING_DATA_DETECTED"
  | "ZIP_TOO_MANY_ENTRIES"
  | "ZIP_UNCOMPRESSED_TOO_LARGE"
  | "ZIP_BOMB_RATIO"
  | "ZIP_PATH_TRAVERSAL"
  | "ZIP_ENCRYPTED_ENTRY"
  | "ZIP_NESTED_ARCHIVE"
  | "SVG_ACTIVE_CONTENT"
  | "SVG_EXTERNAL_REFERENCE"
  | "SVG_DTD_DISALLOWED"
  | "PDF_ACTIVE_CONTENT";

export interface GuardPolicy {
  maxBytes: number;
  /** Default: 1 */
  minBytes?: number;
  allow: AllowedMime[];
  /** Default: true */
  strictMimeMatch?: boolean;
  /** Default: true */
  strictExtensionMatch?: boolean;
  filename?: {
    /** Default: true */
    blockDoubleExtensions?: boolean;
    /** Default: 255 */
    maxLength?: number;
  };
  image?: {
    /** Default: 8192 */
    maxWidth?: number;
    /** Default: 8192 */
    maxHeight?: number;
    /** Default: 25_000_000 */
    maxPixels?: number;
    /** Default: false */
    rejectTrailingData?: boolean;
  };
  zip?: {
    /** Default: 500 */
    maxEntries?: number;
    /** Default: 50 MiB */
    maxUncompressedBytes?: number;
    /** Default: 100 */
    maxCompressionRatio?: number;
    /** Default: true */
    blockPathTraversal?: boolean;
    /** Default: true */
    blockEncrypted?: boolean;
    /** Default: true */
    blockNestedArchives?: boolean;
  };
  svg?: {
    /** Default: true */
    rejectActiveContent?: boolean;
    /** Default: true */
    rejectExternalReferences?: boolean;
    /** Default: true */
    rejectDtd?: boolean;
  };
  pdf?: {
    /** Default: true */
    rejectActiveContent?: boolean;
  };
}

export interface InspectContext {
  filename?: string;
  declaredMime?: string;
}

export interface VerdictMeta {
  width?: number;
  height?: number;
  pixels?: number;
  zipEntries?: number;
  zipUncompressedBytes?: number;
}

export type GuardVerdict =
  | {
      ok: true;
      detectedMime: AllowedMime;
      extension: string;
      size: number;
      safeFilename?: string;
      meta: VerdictMeta;
      warnings: string[];
    }
  | {
      ok: false;
      code: RejectionCode;
      message: string;
      detectedMime?: AllowedMime;
      details?: Record<string, unknown>;
    };

export type GuardRejection = Extract<GuardVerdict, { ok: false }>;
export type GuardAcceptance = Extract<GuardVerdict, { ok: true }>;

export interface UploadGuard {
  inspect(bytes: Uint8Array, context?: InspectContext): GuardVerdict;
  inspectBlob(blob: Blob, context?: InspectContext): Promise<GuardVerdict>;
}

// ---------------------------------------------------------------------------
// Defaults & resolved (fully-populated) policy
// ---------------------------------------------------------------------------

export const ALL_MIMES: readonly AllowedMime[] = Object.freeze([
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/gif",
  "application/zip",
  "image/svg+xml",
  "application/pdf",
]);

/** Canonical extensions (lowercase, no dot) per detected MIME. First entry is preferred. */
export const MIME_EXTENSIONS: Readonly<Record<AllowedMime, readonly string[]>> = Object.freeze({
  "image/png": Object.freeze(["png"]),
  "image/jpeg": Object.freeze(["jpg", "jpeg"]),
  "image/webp": Object.freeze(["webp"]),
  "image/gif": Object.freeze(["gif"]),
  "application/zip": Object.freeze(["zip"]),
  "image/svg+xml": Object.freeze(["svg"]),
  "application/pdf": Object.freeze(["pdf"]),
});

export interface ResolvedPolicy {
  readonly maxBytes: number;
  readonly minBytes: number;
  readonly allow: ReadonlySet<AllowedMime>;
  readonly strictMimeMatch: boolean;
  readonly strictExtensionMatch: boolean;
  readonly filename: {
    readonly blockDoubleExtensions: boolean;
    readonly maxLength: number;
  };
  readonly image: {
    readonly maxWidth: number;
    readonly maxHeight: number;
    readonly maxPixels: number;
    readonly rejectTrailingData: boolean;
  };
  readonly zip: {
    readonly maxEntries: number;
    readonly maxUncompressedBytes: number;
    readonly maxCompressionRatio: number;
    readonly blockPathTraversal: boolean;
    readonly blockEncrypted: boolean;
    readonly blockNestedArchives: boolean;
  };
  readonly svg: {
    readonly rejectActiveContent: boolean;
    readonly rejectExternalReferences: boolean;
    readonly rejectDtd: boolean;
  };
  readonly pdf: {
    readonly rejectActiveContent: boolean;
  };
}

export const DEFAULTS = Object.freeze({
  minBytes: 1,
  strictMimeMatch: true,
  strictExtensionMatch: true,
  filename: Object.freeze({
    blockDoubleExtensions: true,
    maxLength: 255,
  }),
  image: Object.freeze({
    maxWidth: 8192,
    maxHeight: 8192,
    maxPixels: 25_000_000,
    rejectTrailingData: false,
  }),
  zip: Object.freeze({
    maxEntries: 500,
    maxUncompressedBytes: 50 * 1024 * 1024,
    maxCompressionRatio: 100,
    blockPathTraversal: true,
    blockEncrypted: true,
    blockNestedArchives: true,
  }),
  svg: Object.freeze({
    rejectActiveContent: true,
    rejectExternalReferences: true,
    rejectDtd: true,
  }),
  pdf: Object.freeze({
    rejectActiveContent: true,
  }),
});

// ---------------------------------------------------------------------------
// Internal inspector contract (not part of the public root export surface)
// ---------------------------------------------------------------------------

export type InspectorResult =
  | { ok: true; meta: VerdictMeta; warnings?: string[] }
  | {
      ok: false;
      code: RejectionCode;
      message: string;
      details?: Record<string, unknown>;
    };

export type Inspector = (bytes: Uint8Array, policy: ResolvedPolicy) => InspectorResult;
