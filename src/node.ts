/**
 * Node.js-only subpath (`blobguard/node`).
 *
 * Opens the file once (refusing symlinks, never blocking on FIFOs), then works only
 * with that descriptor: `fstat()` checks the type and the guard's size gate before
 * any buffer is allocated, so the path cannot be swapped between check and read.
 */

import { constants } from "node:fs";
import { lstat, open, type FileHandle } from "node:fs/promises";
import type { GuardVerdict, InspectContext, UploadGuard } from "./types.js";

/** Maximum inspection attempts when the file changes size while it is being read. */
const MAX_CONCURRENT_GROWTH_RETRIES = 2;
/** Starting byte offset when reading a file handle from the beginning. */
const INITIAL_READ_OFFSET = 0;
/** Placeholder buffer size returned when a read is aborted because the file changed. */
const EMPTY_FILE_SIZE = 0;
/** Size of the probe read that detects bytes appended after the expected end of file. */
const GROWTH_PROBE_BYTES = 1;
/** Flag value of an `fs.constants` entry the platform does not support. */
const UNSUPPORTED_OPEN_FLAG = 0;
/** `open()` error codes meaning the final path component is a symbolic link under `O_NOFOLLOW`. */
const SYMLINK_OPEN_ERROR_CODES: ReadonlySet<string> = new Set(["ELOOP", "EMLINK"]);

/** `O_NOFOLLOW` where supported (POSIX); `0` on Windows, where an `lstat()` pre-check is used. */
const OPEN_NO_FOLLOW = constants.O_NOFOLLOW ?? UNSUPPORTED_OPEN_FLAG;
/** Read-only, no symlink follow, and non-blocking so opening a FIFO cannot hang a libuv thread. */
const OPEN_FLAGS =
  constants.O_RDONLY | OPEN_NO_FOLLOW | (constants.O_NONBLOCK ?? UNSUPPORTED_OPEN_FLAG);

/**
 * Build the error thrown for paths that are not regular files.
 *
 * @param filePath - Path that was inspected.
 * @returns An `Error` with a stable message.
 */
function notRegularFileError(filePath: string): Error {
  return new Error(`inspectFilePath: path is not a regular file: ${filePath}`);
}

/**
 * Build the error thrown for symbolic links.
 *
 * @param filePath - Path that was inspected.
 * @returns An `Error` with a stable message.
 */
function symlinkError(filePath: string): Error {
  return new Error(`inspectFilePath: refusing to follow symbolic link: ${filePath}`);
}

/**
 * Open `filePath` read-only without following a final-component symlink.
 *
 * Where `O_NOFOLLOW` is unavailable (Windows), an `lstat()` pre-check rejects symlinks
 * instead; the descriptor is still re-checked with `fstat()` after opening.
 *
 * @param filePath - Path to a regular file on the local filesystem.
 * @returns The opened file handle.
 * @throws {Error} If the path is a symlink, a directory, missing, or cannot be opened.
 */
async function openWithoutFollowing(filePath: string): Promise<FileHandle> {
  if (OPEN_NO_FOLLOW === UNSUPPORTED_OPEN_FLAG) {
    const linkStats = await lstat(filePath);
    if (linkStats.isSymbolicLink()) throw symlinkError(filePath);
    if (!linkStats.isFile()) throw notRegularFileError(filePath);
  }
  try {
    return await open(filePath, OPEN_FLAGS);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code !== undefined && SYMLINK_OPEN_ERROR_CODES.has(code)) throw symlinkError(filePath);
    if (code === "EISDIR") throw notRegularFileError(filePath);
    throw error;
  }
}

/**
 * Read exactly `byteLength` bytes from the start of `fileHandle`, then probe one more byte.
 *
 * @param fileHandle - Open handle of a regular file.
 * @param byteLength - Size reported by `fstat()` and already accepted by the guard's size gate.
 * @returns The file bytes, or `undefined` if the file shrank or grew during the read.
 * @throws {Error} If filesystem I/O fails.
 */
async function readExactly(
  fileHandle: FileHandle,
  byteLength: number,
): Promise<ArrayBuffer | undefined> {
  const bytes = new Uint8Array(byteLength);
  let offset = INITIAL_READ_OFFSET;
  while (offset < byteLength) {
    const { bytesRead } = await fileHandle.read(bytes, offset, byteLength - offset, offset);
    if (bytesRead === 0) return undefined; // Shrank mid-read.
    offset += bytesRead;
  }
  const probe = new Uint8Array(GROWTH_PROBE_BYTES);
  const { bytesRead: extraBytes } = await fileHandle.read(probe, 0, GROWTH_PROBE_BYTES, byteLength);
  return extraBytes > 0 ? undefined : bytes.buffer;
}

/**
 * Inspect a regular file on disk using an existing {@link UploadGuard}.
 *
 * Opens the file once with `O_NOFOLLOW | O_NONBLOCK` (symlinks are refused, FIFOs cannot
 * block), then uses `fstat()` on that descriptor so non-regular, empty, too-small, or
 * oversized files are rejected before any buffer is allocated. After reading the expected
 * bytes it probes for one more byte; if the file changed size mid-read it retries once
 * and then fails closed with `MALFORMED_FILE`.
 *
 * @param guard - Validator instance created with `createGuard`.
 * @param filePath - Path to a regular file on the local filesystem.
 * @param context - Optional untrusted filename and declared MIME metadata.
 * @returns A promise resolving to a structured {@link GuardVerdict}.
 * @throws {TypeError} If `guard` is not an {@link UploadGuard} or `filePath` is empty/non-string.
 * @throws {Error} If `filePath` does not exist, is a symbolic link, or is not a regular file
 *   (e.g., a directory, FIFO, or device).
 *
 * @example
 * ```ts
 * import { createGuard } from "blobguard";
 * import { inspectFilePath } from "blobguard/node";
 *
 * const guard = createGuard({ maxBytes: 10 * 1024 * 1024, allow: ["application/pdf"] });
 * const verdict = await inspectFilePath(guard, "/tmp/upload_123", {
 *   filename: "report.pdf",
 *   declaredMime: "application/pdf",
 * });
 * if (!verdict.ok) {
 *   console.warn(verdict.code, verdict.message);
 * }
 * ```
 *
 * @see https://szwedzik.github.io/blobguard-docs/reference/api#inspectfilepath-guard-filepath-context
 */
export async function inspectFilePath(
  guard: UploadGuard,
  filePath: string,
  context?: InspectContext,
): Promise<GuardVerdict> {
  if (
    guard === null ||
    typeof guard !== "object" ||
    typeof guard.inspect !== "function" ||
    typeof guard.inspectBlob !== "function"
  ) {
    throw new TypeError("inspectFilePath: expected an UploadGuard instance");
  }
  if (typeof filePath !== "string" || filePath.length === 0) {
    throw new TypeError("inspectFilePath: filePath must be a non-empty string");
  }

  const fileHandle = await openWithoutFollowing(filePath);
  try {
    for (let attempt = 0; attempt < MAX_CONCURRENT_GROWTH_RETRIES; attempt++) {
      const handleStats = await fileHandle.stat();
      if (!handleStats.isFile()) throw notRegularFileError(filePath);

      let changedDuringRead = false;
      const expectedSize = handleStats.size;
      // inspectBlob applies the size gate to `size` before calling arrayBuffer().
      const lazyBlob = {
        size: expectedSize,
        type: "",
        async arrayBuffer(): Promise<ArrayBuffer> {
          const fileBytes = await readExactly(fileHandle, expectedSize);
          if (fileBytes === undefined) {
            changedDuringRead = true;
            return new ArrayBuffer(EMPTY_FILE_SIZE);
          }
          return fileBytes;
        },
      } as unknown as Blob;

      const verdict = await guard.inspectBlob(lazyBlob, context);
      if (!changedDuringRead) return verdict;
    }
  } finally {
    await fileHandle.close();
  }

  return {
    ok: false,
    code: "MALFORMED_FILE",
    message: "File size changed concurrently during inspection",
  };
}

export type {
  AllowedMime,
  FilenamePolicy,
  GuardAcceptance,
  GuardPolicy,
  GuardRejection,
  GuardVerdict,
  ImagePolicy,
  InspectContext,
  PdfPolicy,
  RejectionCode,
  SvgPolicy,
  UploadGuard,
  VerdictMeta,
  ZipPolicy,
} from "./types.js";
