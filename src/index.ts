/**
 * `blobguard` — zero-dependency, universal pre-flight security validator for
 * untrusted file uploads.
 *
 * This entrypoint is 100% runtime-agnostic (zero `node:*` imports).
 * Node.js filesystem helpers live in `blobguard/node`.
 */

export { createGuard } from "./guard.js";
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
