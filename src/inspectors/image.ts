/**
 * Shared helpers for image inspectors: dimension / pixel-flood enforcement
 * and trailing-data handling.
 */

import { MalformedError } from "../bytes.js";
import type { InspectorResult, ResolvedPolicy, VerdictMeta } from "../types.js";

/**
 * Cumulative pixel budget for all frames of an animated image (GIF, APNG, animated WebP),
 * as a multiple of `image.maxPixels`. Bounds total decode work for animations whose
 * individual frames each pass `maxPixels`.
 */
export const ANIMATION_PIXEL_BUDGET_FACTOR = 16;

/** Result of validating image or frame dimensions against policy limits. */
export type DimensionCheck =
  { ok: true; meta: VerdictMeta } | Extract<InspectorResult, { ok: false }>;

/**
 * Enforce `maxPixels` first (so a 65535×65535 flood is reported as
 * `IMAGE_PIXEL_FLOOD` even though it also exceeds width/height), then
 * `maxWidth` / `maxHeight`. Zero, negative, or non-integer dimensions are malformed.
 *
 * @param width - Image or frame width in pixels.
 * @param height - Image or frame height in pixels.
 * @param policy - Resolved guard policy containing image dimension caps.
 * @param label - Format or frame label included in diagnostic messages.
 * @returns Either `{ ok: true, meta }` with `{ width, height, pixels }` or a rejection result.
 * @throws {MalformedError} If `width` or `height` is not a positive safe integer.
 */
export function checkDimensions(
  width: number,
  height: number,
  policy: ResolvedPolicy,
  label = "Image",
): DimensionCheck {
  if (!Number.isSafeInteger(width) || !Number.isSafeInteger(height) || width <= 0 || height <= 0) {
    throw new MalformedError(`${label} has invalid dimensions ${width}x${height}`, {
      width,
      height,
    });
  }
  const { maxWidth, maxHeight, maxPixels } = policy.image;
  const pixels = width * height;
  // BigInt comparison stays exact even when `width * height` exceeds 2^53.
  if (BigInt(width) * BigInt(height) > BigInt(Math.floor(maxPixels))) {
    return {
      ok: false,
      code: "IMAGE_PIXEL_FLOOD",
      message: `${label} has ${pixels} pixels (max ${maxPixels})`,
      details: { width, height, pixels, maxPixels },
    };
  }
  if (width > maxWidth || height > maxHeight) {
    return {
      ok: false,
      code: "IMAGE_DIMENSIONS_EXCEEDED",
      message: `${label} is ${width}x${height} (max ${maxWidth}x${maxHeight})`,
      details: { width, height, maxWidth, maxHeight },
    };
  }
  return { ok: true, meta: { width, height, pixels } };
}

/**
 * Enforce the cumulative animation pixel budget (`maxPixels × ANIMATION_PIXEL_BUDGET_FACTOR`).
 *
 * @param totalPixels - Sum of the pixel areas of every frame seen so far.
 * @param policy - Resolved guard policy containing `image.maxPixels`.
 * @param label - Format label included in diagnostic messages.
 * @returns An `IMAGE_PIXEL_FLOOD` rejection when the budget is exceeded, otherwise `undefined`.
 */
export function checkCumulativePixels(
  totalPixels: number,
  policy: ResolvedPolicy,
  label: string,
): Extract<InspectorResult, { ok: false }> | undefined {
  const maxTotalPixels = policy.image.maxPixels * ANIMATION_PIXEL_BUDGET_FACTOR;
  if (totalPixels <= maxTotalPixels) return undefined;
  return {
    ok: false,
    code: "IMAGE_PIXEL_FLOOD",
    message: `${label} frames total ${totalPixels} pixels (max ${maxTotalPixels})`,
    details: { totalPixels, maxTotalPixels },
  };
}

/**
 * Finalize an image verdict given the offset where the format's logical end
 * marker finished. Trailing bytes are rejected or emitted as a warning depending
 * on `policy.image.rejectTrailingData`.
 *
 * @param meta - Extracted image metadata (`width`, `height`, `pixels`).
 * @param logicalEnd - Byte offset immediately after the format's logical end marker.
 * @param byteLength - Total byte length of the inspected input buffer.
 * @param policy - Resolved guard policy.
 * @param marker - Human-readable name of the end marker (for example `"PNG IEND"`).
 * @returns An accepted result (optionally with a warning) or a `TRAILING_DATA_DETECTED` rejection.
 */
export function finishWithTrailing(
  meta: VerdictMeta,
  logicalEnd: number,
  byteLength: number,
  policy: ResolvedPolicy,
  marker: string,
): InspectorResult {
  const trailingByteCount = byteLength - logicalEnd;
  if (trailingByteCount <= 0) return { ok: true, meta };
  if (policy.image.rejectTrailingData) {
    return {
      ok: false,
      code: "TRAILING_DATA_DETECTED",
      message: `${trailingByteCount} bytes of trailing data after ${marker}`,
      details: { trailingBytes: trailingByteCount, offset: logicalEnd },
    };
  }
  return {
    ok: true,
    meta,
    warnings: [`${trailingByteCount} bytes of trailing data after ${marker}`],
  };
}
