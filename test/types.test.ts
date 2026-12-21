import { describe, expectTypeOf, it } from "vitest";
import {
  createGuard,
  type AllowedMime,
  type FilenamePolicy,
  type GuardAcceptance,
  type GuardPolicy,
  type GuardRejection,
  type GuardVerdict,
  type ImagePolicy,
  type InspectContext,
  type PdfPolicy,
  type RejectionCode,
  type SvgPolicy,
  type UploadGuard,
  type VerdictMeta,
  type ZipPolicy,
} from "../src/index.js";
import { inspectFilePath } from "../src/node.js";

describe("public TypeScript types", () => {
  it("accepts readonly `as const` allowlists and named sub-policies", () => {
    const allow = ["image/png", "image/jpeg", "image/webp"] as const;
    const filename: FilenamePolicy = { blockDoubleExtensions: true, maxLength: 120 };
    const image: ImagePolicy = {
      maxWidth: 4096,
      maxHeight: 4096,
      maxPixels: 12_000_000,
      rejectTrailingData: true,
    };
    const zip: ZipPolicy = {
      maxEntries: 100,
      maxUncompressedBytes: 1024 * 1024,
      maxCompressionRatio: 50,
    };
    const svg: SvgPolicy = {
      rejectActiveContent: true,
      rejectExternalReferences: true,
      rejectDtd: true,
    };
    const pdf: PdfPolicy = { rejectActiveContent: true };

    const policy: GuardPolicy = {
      maxBytes: 5 * 1024 * 1024,
      allow,
      filename,
      image,
      zip,
      svg,
      pdf,
    };

    const guard = createGuard(policy);
    expectTypeOf(guard).toEqualTypeOf<UploadGuard>();
  });

  it("narrows GuardVerdict cleanly on ok", () => {
    const guard = createGuard({ maxBytes: 1024, allow: ["image/png"] as const });
    const verdict = guard.inspect(new Uint8Array([1, 2, 3]));
    expectTypeOf(verdict).toEqualTypeOf<GuardVerdict>();

    if (verdict.ok) {
      expectTypeOf(verdict).toEqualTypeOf<GuardAcceptance>();
      expectTypeOf(verdict.detectedMime).toEqualTypeOf<AllowedMime>();
      expectTypeOf(verdict.extension).toEqualTypeOf<string>();
      expectTypeOf(verdict.size).toEqualTypeOf<number>();
      expectTypeOf(verdict.meta).toEqualTypeOf<VerdictMeta>();
      expectTypeOf(verdict.warnings).toEqualTypeOf<string[]>();
    } else {
      expectTypeOf(verdict).toEqualTypeOf<GuardRejection>();
      expectTypeOf(verdict.code).toEqualTypeOf<RejectionCode>();
      expectTypeOf(verdict.message).toEqualTypeOf<string>();
      expectTypeOf(verdict.detectedMime).toEqualTypeOf<AllowedMime | undefined>();
      expectTypeOf(verdict.details).toEqualTypeOf<Record<string, unknown> | undefined>();
    }
  });

  it("accepts Uint8Array, ArrayBuffer-backed Uint8Array, Node Buffer, Blob, and File", () => {
    const guard = createGuard({ maxBytes: 1024, allow: ["image/png"] as const });
    expectTypeOf(guard.inspect).toBeCallableWith(new Uint8Array(0));
    expectTypeOf(guard.inspect).toBeCallableWith(Buffer.alloc(0));
    expectTypeOf(guard.inspect).toBeCallableWith(new Uint8Array(0), {
      filename: "a.png",
    } satisfies InspectContext);
    expectTypeOf(guard.inspectBlob).toBeCallableWith(new Blob());
    expectTypeOf(guard.inspectBlob).toBeCallableWith(new File([], "a.png"));
    expectTypeOf(guard.inspectBlob).returns.toEqualTypeOf<Promise<GuardVerdict>>();
  });

  it("types inspectFilePath from blobguard/node cleanly", () => {
    expectTypeOf(inspectFilePath).parameters.toEqualTypeOf<
      [guard: UploadGuard, filePath: string, context?: InspectContext | undefined]
    >();
    expectTypeOf(inspectFilePath).returns.toEqualTypeOf<Promise<GuardVerdict>>();
  });
});
