/**
 * Node.js-only subpath (`blobguard/node`).
 *
 * Uses `node:fs/promises` to check `stat().size` against the guard's size gate
 * before opening or reading file bytes into memory.
 */

import { Buffer } from "node:buffer";
import { open, stat } from "node:fs/promises";
import type { GuardVerdict, InspectContext, UploadGuard } from "./types.js";

async function readBoundedBytes(filePath: string, maxToAllocate: number): Promise<
  | { kind: "ok"; buffer: ArrayBuffer }
  | { kind: "grew"; newSize: number }
> {
  const fh = await open(filePath, "r");
  try {
    const fhStat = await fh.stat();
    if (!fhStat.isFile()) {
      throw new Error(`inspectFilePath: path is not a regular file: ${filePath}`);
    }
    if (fhStat.size > maxToAllocate) {
      return { kind: "grew", newSize: fhStat.size };
    }
    const target = fhStat.size;
    const buf = Buffer.allocUnsafe(target);
    let offset = 0;
    while (offset < target) {
      const { bytesRead } = await fh.read(buf, offset, target - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    return {
      kind: "ok",
      buffer: buf.buffer.slice(buf.byteOffset, buf.byteOffset + offset),
    };
  } finally {
    await fh.close();
  }
}

/**
 * Inspect a regular file on disk using an existing {@link UploadGuard}.
 *
 * Calls `stat(filePath)` first so empty, too-small, or oversized files are rejected
 * without opening or reading their contents into memory. If the file grows between
 * `stat()` and `open()`, performs one bounded retry before failing closed with
 * `MALFORMED_FILE`.
 *
 * @param guard - Validator instance created with `createGuard`.
 * @param filePath - Path to a regular file on the local filesystem.
 * @param context - Optional untrusted filename and declared MIME metadata.
 * @returns A promise resolving to a structured {@link GuardVerdict}.
 * @throws {TypeError} If `guard` is not an {@link UploadGuard} or `filePath` is empty/non-string.
 * @throws {Error} If `filePath` does not exist or is not a regular file (e.g., a directory).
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

  const initialStat = await stat(filePath);
  if (!initialStat.isFile()) {
    throw new Error(`inspectFilePath: path is not a regular file: ${filePath}`);
  }

  let currentSize = initialStat.size;

  // Bounded retry (max 2 attempts) in case the file grows between stat() and open().
  for (let attempt = 0; attempt < 2; attempt++) {
    let grewTo: number | undefined;
    const sizeToCheck = currentSize;

    const lazyBlob = {
      size: sizeToCheck,
      type: "",
      async arrayBuffer(): Promise<ArrayBuffer> {
        const res = await readBoundedBytes(filePath, sizeToCheck);
        if (res.kind === "grew") {
          grewTo = res.newSize;
          return new ArrayBuffer(0);
        }
        return res.buffer;
      },
    } as unknown as Blob;

    const verdict = await guard.inspectBlob(lazyBlob, context);
    if (grewTo === undefined) {
      return verdict;
    }
    currentSize = grewTo;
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
