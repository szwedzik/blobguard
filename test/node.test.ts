import { execFileSync } from "node:child_process";
import { mkdtemp, rm, symlink, truncate, writeFile, type FileHandle } from "node:fs/promises";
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
    lstat: vi.fn(actual.lstat),
  };
});

const actualFs = await vi.importActual<typeof import("node:fs/promises")>("node:fs/promises");

/** Let the next `open()` succeed normally, then hand its FileHandle to `patch` for spying. */
function interceptNextOpen(patch: (handle: FileHandle) => void): void {
  vi.mocked(fsPromises.open).mockImplementationOnce(
    async (...args: Parameters<typeof actualFs.open>) => {
      const handle = await actualFs.open(...args);
      patch(handle);
      return handle;
    },
  );
}

/** Make `handle.stat()` under-report the size, as if the file grew right after fstat(). */
function underReportSize(handle: FileHandle, once: boolean): void {
  const realStat = handle.stat.bind(handle);
  const lyingStat = (async () => {
    const stats = await realStat();
    stats.size -= 10;
    return stats;
  }) as typeof handle.stat;
  const spy = vi.spyOn(handle, "stat");
  if (once) spy.mockImplementationOnce(lyingStat);
  else spy.mockImplementation(lyingStat);
}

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
    // One open(), then only fstat() on the descriptor: no path-based stat() → open() TOCTOU.
    expect(fsPromises.open).toHaveBeenCalledOnce();
    expect(fsPromises.stat).not.toHaveBeenCalled();
  });

  it("rejects an oversized file via fstat() BEFORE reading bytes", async () => {
    const guard = createGuard({
      maxBytes: 1024,
      allow: ["image/png"],
    });

    const bigPath = join(dir, "huge.bin");
    await writeFile(bigPath, new Uint8Array(0));
    // Sparse 10 MiB file on disk
    await truncate(bigPath, 10 * 1024 * 1024);
    vi.clearAllMocks();
    let readSpy: ReturnType<typeof vi.spyOn> | undefined;
    interceptNextOpen((handle) => {
      readSpy = vi.spyOn(handle, "read");
    });

    const verdict = await inspectFilePath(guard, bigPath, { filename: "huge.png" });
    expect(verdict).toMatchObject({
      ok: false,
      code: "FILE_TOO_LARGE",
      details: { size: 10 * 1024 * 1024, maxBytes: 1024 },
    });
    expect(fsPromises.open).toHaveBeenCalledOnce();
    expect(readSpy).not.toHaveBeenCalled();
  });

  it("rejects empty and too-small files via fstat() BEFORE reading bytes", async () => {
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

    const readSpies: Array<ReturnType<typeof vi.spyOn>> = [];
    const spyOnRead = (handle: FileHandle) => readSpies.push(vi.spyOn(handle, "read"));
    interceptNextOpen(spyOnRead);
    interceptNextOpen(spyOnRead);

    const emptyVerdict = await inspectFilePath(guard, emptyPath);
    expect(emptyVerdict).toMatchObject({ ok: false, code: "EMPTY_FILE" });

    const smallVerdict = await inspectFilePath(guard, smallPath);
    expect(smallVerdict).toMatchObject({ ok: false, code: "FILE_TOO_SMALL" });
    expect(readSpies).toHaveLength(2);
    for (const spy of readSpies) expect(spy).not.toHaveBeenCalled();
  });

  it("fails closed with MALFORMED_FILE when the file keeps growing mid-read", async () => {
    const guard = createGuard({ maxBytes: 1024 * 1024, allow: ["image/png"] });
    const pngPath = join(dir, "growing.png");
    await writeFile(pngPath, makePng());
    interceptNextOpen((handle) => underReportSize(handle, false));

    expect(await inspectFilePath(guard, pngPath)).toEqual({
      ok: false,
      code: "MALFORMED_FILE",
      message: "File size changed concurrently during inspection",
    });
  });

  it("retries once when the file grew during the first read", async () => {
    const guard = createGuard({ maxBytes: 1024 * 1024, allow: ["image/png"] });
    const pngPath = join(dir, "grew-once.png");
    await writeFile(pngPath, makePng({ width: 3, height: 2 }));
    interceptNextOpen((handle) => underReportSize(handle, true));

    expect(await inspectFilePath(guard, pngPath)).toMatchObject({
      ok: true,
      meta: { width: 3, height: 2 },
    });
    expect(fsPromises.open).toHaveBeenCalledOnce();
  });

  it("refuses to follow symbolic links", async (ctx) => {
    const guard = createGuard({ maxBytes: 1024 * 1024, allow: ["image/png"] });
    const targetPath = join(dir, "real.png");
    const linkPath = join(dir, "link.png");
    await writeFile(targetPath, makePng());
    try {
      await symlink(targetPath, linkPath);
    } catch {
      ctx.skip(); // e.g. Windows without symlink privilege
      return;
    }
    await expect(inspectFilePath(guard, linkPath)).rejects.toThrow(/symbolic link/);
    expect(await inspectFilePath(guard, targetPath)).toMatchObject({ ok: true });
  });

  it.skipIf(process.platform === "win32")(
    "rejects FIFOs and devices without blocking on open()",
    async () => {
      const guard = createGuard({ maxBytes: 1024, allow: ["image/png"] });
      const fifoPath = join(dir, "pipe");
      execFileSync("mkfifo", [fifoPath]);
      await expect(inspectFilePath(guard, fifoPath)).rejects.toThrow(/not a regular file/);
      await expect(inspectFilePath(guard, "/dev/null")).rejects.toThrow(/not a regular file/);
    },
  );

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
    await expect(inspectFilePath(null as unknown as UploadGuard, "a.png")).rejects.toThrow(
      TypeError,
    );
    await expect(inspectFilePath(guard, "")).rejects.toThrow(TypeError);
  });
});
