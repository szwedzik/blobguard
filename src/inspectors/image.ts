/**
 * Shared helpers for image inspectors: dimension / pixel-flood enforcement
 * and trailing-data handling.
 */

import { MalformedError } from "../bytes.js";
import type { InspectorResult, ResolvedPolicy, VerdictMeta } from "../types.js";

export type DimensionCheck =
  | { ok: true; meta: VerdictMeta }
  | Extract<InspectorResult, { ok: false }>;

/**
 * Enforce `maxPixels` first (so a 65535x65535 flood is reported as
 * IMAGE_PIXEL_FLOOD even though it also exceeds width/height), then
 * `maxWidth` / `maxHeight`. Zero dimensions are malformed.
 */
export function checkDimensions(
  width: number,
  height: number,
  policy: ResolvedPolicy,
  label = "Image",
): DimensionCheck {
  if (!Number.isSafeInteger(width) || !Number.isSafeInteger(height) || width <= 0 || height <= 0) {
    throw new MalformedError(`${label} has invalid dimensions ${width}x${height}`, { width, height });
  }
  const { maxWidth, maxHeight, maxPixels } = policy.image;
  const pixels = width * height; // <= 2^48, exact in float64
  if (pixels > maxPixels) {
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
 * Finalise an image verdict given the offset where the format's logical end
 * marker finished. Bytes after it are rejected or reported as a warning.
 */
export function finishWithTrailing(
  meta: VerdictMeta,
  logicalEnd: number,
  byteLength: number,
  policy: ResolvedPolicy,
  marker: string,
): InspectorResult {
  const trailing = byteLength - logicalEnd;
  if (trailing <= 0) return { ok: true, meta };
  if (policy.image.rejectTrailingData) {
    return {
      ok: false,
      code: "TRAILING_DATA_DETECTED",
      message: `${trailing} bytes of trailing data after ${marker}`,
      details: { trailingBytes: trailing, offset: logicalEnd },
    };
  }
  return { ok: true, meta, warnings: [`${trailing} bytes of trailing data after ${marker}`] };
}
