import { mkdtemp, rm, truncate, writeFile } from "node:fs/promises";
import * as fsPromises from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createGuard, type UploadGuard } from "../src/index.js";
import { inspectFilePath } from "../src/node.js";
import { makePdf, makePng, makeSvg, makeZip } from "./fixtures.js";

vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return {
    ...actual,
    open: vi.fn(actual.open),
    stat: vi.fn(actual.stat),
  };
});

describe("inspectFilePath (blobguard/node)", () => {
  let dir = "";

  beforeEach(async () => {
    vi.clearAllMocks();
    dir = await mkdtemp(join(tmpdir(), "blobguard-test-"));
  });

  afterEach(async () => {
    if (dir !== "") {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("inspects valid files on disk and returns accurate verdicts", async () => {
    const guard = createGuard({
      maxBytes: 1024 * 1024,
      allow: ["image/png", "application/zip", "image/svg+xml", "application/pdf"],
    });

    const pngPath = join(dir, "upload_tmp_123"); // temp upload path without extension
    await writeFile(pngPath, makePng({ width: 16, height: 9 }));

    const verdict = await inspectFilePath(guard, pngPath, {
      filename: "banner.png",
      declaredMime: "image/png",
    });

    expect(verdict).toEqual({
      ok: true,
      detectedMime: "image/png",
      extension: "png",
      size: makePng({ width: 16, height: 9 }).length,
      safeFilename: "banner.png",
      meta: { width: 16, height: 9, pixels: 144 },
      warnings: [],
    });
    expect(fsPromises.stat).toHaveBeenCalledOnce();
    expect(fsPromises.open).toHaveBeenCalledOnce();
  });

  it("rejects an oversized file via stat() BEFORE opening or reading bytes", async () => {
    const guard = createGuard({
      maxBytes: 1024,
      allow: ["image/png"],
    });

    const bigPath = join(dir, "huge.bin");
    await writeFile(bigPath, new Uint8Array(0));
    // Sparse 10 MiB file on disk
    await truncate(bigPath, 10 * 1024 * 1024);
    vi.clearAllMocks();

    const verdict = await inspectFilePath(guard, bigPath, { filename: "huge.png" });
    expect(verdict).toMatchObject({
      ok: false,
      code: "FILE_TOO_LARGE",
      details: { size: 10 * 1024 * 1024, maxBytes: 1024 },
    });
    expect(fsPromises.stat).toHaveBeenCalledOnce();
    expect(fsPromises.open).not.toHaveBeenCalled();
  });

  it("rejects empty and too-small files via stat() BEFORE opening or reading bytes", async () => {
    const guard = createGuard({
      maxBytes: 1024,
      minBytes: 32,
      allow: ["image/png"],
    });

    const emptyPath = join(dir, "empty.bin");
    await writeFile(emptyPath, new Uint8Array(0));
    const smallPath = join(dir, "small.bin");
    await writeFile(smallPath, new Uint8Array(10));
    vi.clearAllMocks();

    const emptyVerdict = await inspectFilePath(guard, emptyPath);
    expect(emptyVerdict).toMatchObject({ ok: false, code: "EMPTY_FILE" });
    expect(fsPromises.open).not.toHaveBeenCalled();

    const smallVerdict = await inspectFilePath(guard, smallPath);
    expect(smallVerdict).toMatchObject({ ok: false, code: "FILE_TOO_SMALL" });
    expect(fsPromises.open).not.toHaveBeenCalled();
  });

  it("blocks malicious SVG, ZIP, and PDF files on disk", async () => {
    const guard = createGuard({
      maxBytes: 1024 * 1024,
      allow: ["application/zip", "image/svg+xml", "application/pdf"],
    });

    const zipPath = join(dir, "slip.zip");
    await writeFile(zipPath, makeZip([{ name: "../../.env" }]));
    expect(await inspectFilePath(guard, zipPath)).toMatchObject({
      ok: false,
      code: "ZIP_PATH_TRAVERSAL",
    });

    const svgPath = join(dir, "xss.svg");
    await writeFile(svgPath, makeSvg("<script>alert(1)</script>"));
    expect(await inspectFilePath(guard, svgPath)).toMatchObject({
      ok: false,
      code: "SVG_ACTIVE_CONTENT",
    });

    const pdfPath = join(dir, "js.pdf");
    await writeFile(pdfPath, makePdf({ catalogExtra: "/J#61vaScript <<>>" }));
    expect(await inspectFilePath(guard, pdfPath)).toMatchObject({
      ok: false,
      code: "PDF_ACTIVE_CONTENT",
    });
  });

  it("rejects directories and missing paths cleanly", async () => {
    const guard = createGuard({ maxBytes: 1024, allow: ["image/png"] });
    await expect(inspectFilePath(guard, dir)).rejects.toThrow(/not a regular file/);
    await expect(inspectFilePath(guard, join(dir, "does-not-exist.png"))).rejects.toThrow();
  });

  it("validates guard and filePath arguments", async () => {
    const guard = createGuard({ maxBytes: 1024, allow: ["image/png"] });
    await expect(inspectFilePath(null as unknown as UploadGuard, "a.png")).rejects.toThrow(TypeError);
    await expect(inspectFilePath(guard, "")).rejects.toThrow(TypeError);
  });
});
