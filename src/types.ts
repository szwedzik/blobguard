/**
 * Public types and policy defaults for `blobguard`.
 *
 * This module is runtime-agnostic: it has zero imports.
 */

/**
 * MIME types supported by `blobguard`'s magic-byte sniffer and format inspectors.
 *
 * @see https://szwedzik.github.io/blobguard-docs/guide/formats
 */
export type AllowedMime =
  | "image/png"
  | "image/jpeg"
  | "image/webp"
  | "image/gif"
  | "application/zip"
  | "image/svg+xml"
  | "application/pdf";

/**
 * Machine-readable reason code returned when {@link GuardVerdict} has `ok: false`.
 *
 * Grouped by pipeline stage:
 * - **Size & type:** `EMPTY_FILE`, `FILE_TOO_SMALL`, `FILE_TOO_LARGE`, `UNSAFE_FILENAME`,
 *   `UNSUPPORTED_TYPE`, `DISALLOWED_MIME`, `MIME_MISMATCH`, `EXTENSION_MISMATCH`, `MALFORMED_FILE`
 * - **Images:** `IMAGE_PIXEL_FLOOD`, `IMAGE_DIMENSIONS_EXCEEDED`, `TRAILING_DATA_DETECTED`
 * - **ZIP:** `ZIP_TOO_MANY_ENTRIES`, `ZIP_UNCOMPRESSED_TOO_LARGE`, `ZIP_BOMB_RATIO`,
 *   `ZIP_PATH_TRAVERSAL`, `ZIP_ENCRYPTED_ENTRY`, `ZIP_NESTED_ARCHIVE`
 * - **SVG:** `SVG_ACTIVE_CONTENT`, `SVG_EXTERNAL_REFERENCE`, `SVG_DTD_DISALLOWED`
 * - **PDF:** `PDF_ACTIVE_CONTENT`
 *
 * @see https://szwedzik.github.io/blobguard-docs/reference/rejection-codes
 */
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

/**
 * Controls for filename hygiene checks when `context.filename` (or `File.name`) is supplied.
 *
 * @see https://szwedzik.github.io/blobguard-docs/reference/policy#filenamepolicy
 */
export interface FilenamePolicy {
  /**
   * Reject dangerous inner extensions before the final extension (e.g., `shell.php.jpg`,
   * `invoice.exe.png`, `page.html.pdf`, `drawing.js.svg`).
   *
   * @defaultValue `true`
   */
  blockDoubleExtensions?: boolean;
  /**
   * Maximum allowed filename length in UTF-16 code units. Must be a positive integer.
   *
   * @defaultValue `255`
   */
  maxLength?: number;
}

/**
 * Controls enforced by the PNG, JPEG, WebP, and GIF binary inspectors.
 *
 * @see https://szwedzik.github.io/blobguard-docs/reference/policy#imagepolicy
 */
export interface ImagePolicy {
  /**
   * Maximum allowed image width in pixels. Must be a finite number `> 0`.
   *
   * @defaultValue `8192`
   */
  maxWidth?: number;
  /**
   * Maximum allowed image height in pixels. Must be a finite number `> 0`.
   *
   * @defaultValue `8192`
   */
  maxHeight?: number;
  /**
   * Maximum allowed pixel count (`width * height`) per image or animation frame. Checked
   * before width/height so extreme pixel floods (e.g., `65535×65535`) report
   * `IMAGE_PIXEL_FLOOD`. All frames of an animated GIF, APNG, or WebP together may hold at
   * most `16 × maxPixels` pixels.
   *
   * @defaultValue `25_000_000`
   */
  maxPixels?: number;
  /**
   * When `true`, reject bytes appearing after the format's logical end marker
   * (`IEND` for PNG, `EOI` for JPEG, RIFF container end for WebP, trailer `0x3B` for GIF)
   * with `TRAILING_DATA_DETECTED`. When `false`, trailing bytes emit a warning instead.
   *
   * @defaultValue `false`
   */
  rejectTrailingData?: boolean;
}

/**
 * Controls enforced by the raw EOCD + Central Directory ZIP inspector.
 *
 * `blobguard` never decompresses ZIP entries; all checks operate strictly on header metadata.
 *
 * @see https://szwedzik.github.io/blobguard-docs/reference/policy#zippolicy
 */
export interface ZipPolicy {
  /**
   * Maximum number of entries allowed in the Central Directory. Must be a positive integer.
   *
   * @defaultValue `500`
   */
  maxEntries?: number;
  /**
   * Maximum total declared uncompressed size across all entries, in bytes.
   * Because `blobguard` never decompresses ZIP payloads, this validates header metadata;
   * downstream extractors must still cap the bytes they actually write.
   *
   * @defaultValue `52_428_800` (50 MiB)
   */
  maxUncompressedBytes?: number;
  /**
   * Maximum allowed `uncompressedSize / compressedSize` ratio. Applied per entry when
   * `uncompressedSize > 4096`, to the archive aggregate when total uncompressed size `> 4096`,
   * and against the real archive byte length. Entries declaring `compressedSize === 0` with
   * `uncompressedSize > 0` and overlapping entry data (Fifield bombs) are always rejected.
   *
   * Because `blobguard` never decompresses ZIP payloads, ratios use **declared** header sizes;
   * downstream extractors must still enforce a hard output byte cap.
   *
   * @defaultValue `100`
   */
  maxCompressionRatio?: number;
  /**
   * Reject entries with `..` path segments, leading `/` or `\`, Windows drive prefixes
   * (e.g., `C:`), null bytes, or symbolic-link entries (regardless of declared host system),
   * including names carried in Info-ZIP Unicode Path extra fields (`ZIP_PATH_TRAVERSAL`).
   *
   * @defaultValue `true`
   */
  blockPathTraversal?: boolean;
  /**
   * Reject entries marked encrypted via general purpose flag bits 0/6 or WinZip AES
   * compression method 99 (`ZIP_ENCRYPTED_ENTRY`).
   *
   * @defaultValue `true`
   */
  blockEncrypted?: boolean;
  /**
   * Reject entries ending in nested archive extensions (`.zip`, `.tar`, `.gz`, `.tgz`,
   * `.rar`, `.7z`, `.jar`, `.apk`), stripping trailing `/`, `\`, `.`, or whitespace padding
   * before matching (`ZIP_NESTED_ARCHIVE`).
   *
   * @defaultValue `true`
   */
  blockNestedArchives?: boolean;
}

/**
 * Controls enforced by the UTF-8 linear SVG token and CSS scanner.
 *
 * @see https://szwedzik.github.io/blobguard-docs/reference/policy#svgpolicy
 */
export interface SvgPolicy {
  /**
   * Reject active elements (`<script>`, `<foreignObject>`, `<iframe>`, `<embed>`, `<object>`,
   * `<applet>`, `<base>`, `<meta>`, `<link>`, `<handler>`, `<listener>`), XSLT
   * (`<xsl:stylesheet>`, `<xsl:transform>`, XSLT namespace declarations, and non-CSS
   * `<?xml-stylesheet?>`), `on*` event handler attributes, SMIL animations targeting active
   * handlers/URIs, `javascript:` / `vbscript:` URIs, and any `data:` URI other than inert
   * raster images (`data:image/png`, `jpeg`, `jpg`, `webp`, `gif`) (`SVG_ACTIVE_CONTENT`).
   *
   * @defaultValue `true`
   */
  rejectActiveContent?: boolean;
  /**
   * Reject any URI scheme (`http:`, `https:`, `file:`, `ftp:`, `mailto:`, etc.) and
   * scheme-relative `//` or `\\` references inside `href`, `xlink:href`, `src`, `srcset`,
   * `poster`, `action`, `formaction`, `ping`, `background`, `codebase`, SMIL
   * `values`/`from`/`to`/`by`, CSS `url(...)`, `image-set(...)`, `@import`, and
   * `<?xml-stylesheet?>` (`SVG_EXTERNAL_REFERENCE`). Fragment (`#id`) and relative
   * references, raster `data:` images, and XML namespace declarations (`xmlns`) remain allowed.
   *
   * @defaultValue `true`
   */
  rejectExternalReferences?: boolean;
  /**
   * Reject `<!DOCTYPE>` and `<!ENTITY>` declarations to block XXE and entity-expansion
   * attacks (`SVG_DTD_DISALLOWED`).
   *
   * @defaultValue `true`
   */
  rejectDtd?: boolean;
}

/**
 * Controls enforced by the PDF header, trailer, and active name-token scanner.
 *
 * @see https://szwedzik.github.io/blobguard-docs/reference/policy#pdfpolicy
 */
export interface PdfPolicy {
  /**
   * Reject dangerous PDF name tokens (normalizing `#XX` hex escapes such as `/J#61vaScript`):
   * `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/EmbeddedFiles`,
   * `/EF`, `/RichMedia`, `/XFA`, `/SubmitForm`, `/GoToR`, `/GoToE`, `/ImportData`,
   * `/Rendition`, `/Sound`, `/Movie`, `/Named`, and `/Encrypt` (`PDF_ACTIVE_CONTENT`).
   *
   * @defaultValue `true`
   */
  rejectActiveContent?: boolean;
}

/**
 * Configuration passed to `createGuard`.
 *
 * All limits are validated eagerly; invalid configurations throw `RangeError` or `TypeError`.
 *
 * @see https://szwedzik.github.io/blobguard-docs/reference/policy
 */
export interface GuardPolicy {
  /**
   * Maximum accepted file size in bytes. Must be a finite number `> 0`.
   */
  maxBytes: number;
  /**
   * Minimum accepted file size in bytes. Must be a finite number `>= 0` and `<= maxBytes`.
   *
   * @defaultValue `1`
   */
  minBytes?: number;
  /**
   * Non-empty allowlist of MIME types permitted by this guard.
   */
  allow: readonly AllowedMime[];
  /**
   * When `true`, reject uploads whose declared MIME type (after lowercasing, stripping
   * `;params`, and normalizing aliases such as `image/jpg` → `image/jpeg`) differs from
   * the sniffed MIME type (`MIME_MISMATCH`). Parameter-only values such as `; charset=utf-8`
   * are also rejected as `MIME_MISMATCH`.
   *
   * @defaultValue `true`
   */
  strictMimeMatch?: boolean;
  /**
   * When `true`, reject uploads whose filename extension does not belong to the canonical
   * extension set for the sniffed MIME type (`EXTENSION_MISMATCH`).
   *
   * @defaultValue `true`
   */
  strictExtensionMatch?: boolean;
  /** Filename hygiene options. */
  filename?: FilenamePolicy;
  /** Binary image inspector options (PNG, JPEG, WebP, GIF). */
  image?: ImagePolicy;
  /** ZIP archive inspector options. */
  zip?: ZipPolicy;
  /** SVG inspector options. */
  svg?: SvgPolicy;
  /** PDF inspector options. */
  pdf?: PdfPolicy;
}

/**
 * Optional untrusted metadata supplied alongside uploaded bytes for consistency
 * and filename-hygiene verification.
 */
export interface InspectContext {
  /**
   * Untrusted original filename (e.g., `req.file.originalname` or `File.name`).
   * Checked for traversal, `:`, Windows reserved device names (`CON`, `NUL`, `COM1`–`COM9`,
   * `LPT1`–`LPT9`), control/BiDi characters, length, and dangerous double extensions
   * (including IIS-style `shell.php;.jpg`).
   */
  filename?: string;
  /**
   * Untrusted declared MIME type (e.g., `Content-Type` header or `File.type`).
   * Compared against the detected magic-byte MIME when `strictMimeMatch` is enabled.
   */
  declaredMime?: string;
}

/**
 * Structural metadata extracted during inspection for accepted files.
 */
export interface VerdictMeta {
  /** Image width in pixels (PNG, JPEG, WebP, GIF). */
  width?: number;
  /** Image height in pixels (PNG, JPEG, WebP, GIF). */
  height?: number;
  /** Total pixel count `width * height` (PNG, JPEG, WebP, GIF). */
  pixels?: number;
  /** Number of entries declared in the ZIP Central Directory. */
  zipEntries?: number;
  /** Total declared uncompressed size across all ZIP entries, in bytes. */
  zipUncompressedBytes?: number;
}

/**
 * Verdict returned when an upload passes every pipeline stage and format inspector.
 *
 * Narrowed automatically when checking `if (verdict.ok)`.
 *
 * @see https://szwedzik.github.io/blobguard-docs/reference/api#guardverdict
 */
export interface GuardAcceptance {
  /**
   * `true` when the upload passed every pipeline stage and format inspector.
   *
   * Checking `if (verdict.ok)` narrows `verdict` to {@link GuardAcceptance}, guaranteeing
   * `detectedMime`, `extension`, `size`, `meta`, and `warnings` are present.
   */
  ok: true;
  /** True MIME type detected from file magic bytes and structure. */
  detectedMime: AllowedMime;
  /** Canonical lowercase file extension without a leading dot (e.g., `"png"`, `"jpg"`). */
  extension: string;
  /** Actual byte length of the inspected payload. */
  size: number;
  /**
   * Trimmed, validated filename when `context.filename` (or `File.name`) was provided.
   * Always safe from control/BiDi characters, path separators, `:`, `..`, Windows reserved
   * device names (`CON`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), and dangerous double extensions
   * (including IIS-style `shell.php;.jpg`).
   */
  safeFilename?: string;
  /**
   * Extracted structural metadata: `width`, `height`, and `pixels` for images;
   * `zipEntries` and `zipUncompressedBytes` for ZIP archives; `{}` for SVG and PDF.
   */
  meta: VerdictMeta;
  /**
   * Non-fatal inspection warnings, such as trailing bytes after `IEND` / `EOI` / RIFF end /
   * GIF trailer when `image.rejectTrailingData` is `false`.
   */
  warnings: string[];
}

/**
 * Verdict returned when an upload is rejected by any pipeline stage or format inspector.
 *
 * Narrowed automatically in the `else` branch of `if (verdict.ok)` or when checking `if (!verdict.ok)`.
 *
 * @see https://szwedzik.github.io/blobguard-docs/reference/api#guardverdict
 */
export interface GuardRejection {
  /**
   * `false` when the upload was rejected by a pipeline stage or format inspector.
   *
   * Checking `if (!verdict.ok)` narrows `verdict` to {@link GuardRejection}, guaranteeing
   * `code` and `message` are present (with optional `detectedMime` and `details`).
   */
  ok: false;
  /**
   * Machine-readable rejection code suitable for API responses, HTTP status mapping, and telemetry.
   *
   * @see https://szwedzik.github.io/blobguard-docs/reference/rejection-codes
   */
  code: RejectionCode;
  /** Human-readable explanation of why the upload was rejected. */
  message: string;
  /** Sniffed MIME type when rejection occurred after magic-byte detection. */
  detectedMime?: AllowedMime;
  /**
   * Optional structured diagnostic context for logging or debugging
   * (e.g., `{ width, height, maxPixels }` for pixel floods, `{ token, offset }` for PDF,
   * or `{ suspected }` for disguised `UNSUPPORTED_TYPE` uploads).
   */
  details?: Record<string, unknown>;
}

/**
 * Discriminated union returned by `inspect`, `inspectBlob`, and `inspectFilePath`.
 *
 * Check `verdict.ok` to narrow cleanly to {@link GuardAcceptance} (`true`) or
 * {@link GuardRejection} (`false`).
 *
 * @example
 * ```ts
 * const verdict = guard.inspect(bytes, { filename: "avatar.png" });
 * if (verdict.ok) {
 *   // Narrowed to GuardAcceptance
 *   console.log(verdict.detectedMime, verdict.extension, verdict.meta.width);
 * } else {
 *   // Narrowed to GuardRejection
 *   console.warn(verdict.code, verdict.message, verdict.details);
 * }
 * ```
 *
 * @see https://szwedzik.github.io/blobguard-docs/reference/api
 */
export type GuardVerdict = GuardAcceptance | GuardRejection;

/**
 * Immutable upload validator returned by `createGuard`.
 *
 * @see https://szwedzik.github.io/blobguard-docs/reference/api#uploadguard
 */
export interface UploadGuard {
  /**
   * Synchronously inspect raw bytes (`Uint8Array` or Node `Buffer`).
   *
   * Safe for `subarray()` slices and pooled Node `Buffer` instances with non-zero `byteOffset`.
   *
   * @param bytes - Untrusted raw bytes to validate.
   * @param context - Optional untrusted filename and declared MIME metadata.
   * @returns A structured {@link GuardVerdict} without mutating `bytes`.
   * @throws {TypeError} If `bytes` is not a `Uint8Array`.
   *
   * @example
   * ```ts
   * const verdict = guard.inspect(bytes, {
   *   filename: "photo.jpg",
   *   declaredMime: "image/jpeg",
   * });
   * if (!verdict.ok) {
   *   throw new Error(`${verdict.code}: ${verdict.message}`);
   * }
   * ```
   */
  inspect(bytes: Uint8Array, context?: InspectContext): GuardVerdict;
  /**
   * Asynchronously inspect a Web `Blob` or `File`.
   *
   * Enforces `minBytes`/`maxBytes` against `blob.size` **before** calling `blob.arrayBuffer()`,
   * then re-checks the actual buffer length after reading. When `blob` is a `File`, defaults
   * `context.filename` to `blob.name` and `context.declaredMime` to `blob.type` if non-empty.
   *
   * @param blob - Untrusted `Blob` or `File` instance.
   * @param context - Optional explicit metadata overriding `File.name` / `File.type`.
   * @returns A promise resolving to a structured {@link GuardVerdict}.
   * @throws {TypeError} If `blob` is not a valid `Blob`-like object.
   *
   * @example
   * ```ts
   * const verdict = await guard.inspectBlob(file);
   * if (verdict.ok) {
   *   console.log(verdict.detectedMime, verdict.safeFilename);
   * } else {
   *   console.warn(verdict.code, verdict.message);
   * }
   * ```
   */
  inspectBlob(blob: Blob, context?: InspectContext): Promise<GuardVerdict>;
}

// ---------------------------------------------------------------------------
// Defaults & resolved (fully-populated) policy
// ---------------------------------------------------------------------------

/** Number of bytes in a kibibyte (KiB). */
const BYTES_PER_KIBIBYTE = 1024;
/** Number of bytes in a mebibyte (MiB). */
const BYTES_PER_MEBIBYTE = BYTES_PER_KIBIBYTE * BYTES_PER_KIBIBYTE;
/** Default maximum total uncompressed size allowed for ZIP archives, in MiB. */
const DEFAULT_ZIP_MAX_UNCOMPRESSED_MIB = 50;

/** Frozen list of every MIME type supported by `blobguard`. */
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

/** Frozen, fully-populated policy object produced by `resolvePolicy`. */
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

/** Default values applied to omitted optional fields in {@link GuardPolicy}. */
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
    maxUncompressedBytes: DEFAULT_ZIP_MAX_UNCOMPRESSED_MIB * BYTES_PER_MEBIBYTE,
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

/** Outcome returned by an individual format inspector before wrapping into a {@link GuardVerdict}. */
export type InspectorResult =
  | { ok: true; meta: VerdictMeta; warnings?: string[] }
  | {
      ok: false;
      code: RejectionCode;
      message: string;
      details?: Record<string, unknown>;
    };

/** Function signature implemented by every format-specific inspector in `src/inspectors/`. */
export type Inspector = (bytes: Uint8Array, policy: ResolvedPolicy) => InspectorResult;
