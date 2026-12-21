/**
 * blobguard — zero-dependency, universal pre-flight security validator for
 * untrusted file uploads.
 *
 * This entrypoint is 100% runtime-agnostic (no `node:*` imports).
 * Node-only helpers live in `blobguard/node`.
 */

export { createGuard } from "./guard.js";
export type {
  AllowedMime,
  GuardPolicy,
  GuardVerdict,
  InspectContext,
  RejectionCode,
  UploadGuard,
  VerdictMeta,
} from "./types.js";
