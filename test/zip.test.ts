import { describe, expect, it } from "vitest";
import { createGuard, type GuardPolicy, type GuardVerdict } from "../src/index.js";
import {
  concat,
  embedAt,
  makeZip,
  u16le,
  u32le,
  unicodePathExtra,
  utf8,
  zipExtraField,
} from "./fixtures.js";

type ZipPolicy = NonNullable<GuardPolicy["zip"]>;

function inspect(bytes: Uint8Array, zip: ZipPolicy = {}): GuardVerdict {
  return createGuard({
    maxBytes: 10 * 1024 * 1024,
    allow: ["application/zip"],
    zip,
  }).inspect(bytes);
}

const codeOf = (v: GuardVerdict) => (v.ok ? "OK" : v.code);

describe("ZIP — valid archives", () => {
  it("accepts a valid multi-entry ZIP and returns accurate meta", () => {
    const zip = makeZip([
      { name: "readme.txt", data: utf8("hello world") },
      { name: "docs/guide.md", data: utf8("# Guide\n") },
    ]);
    expect(inspect(zip)).toEqual({
      ok: true,
      detectedMime: "application/zip",
      extension: "zip",
      size: zip.length,
      meta: { zipEntries: 2, zipUncompressedBytes: 19 },
      warnings: [],
    });
  });

  it("accepts an empty ZIP archive (EOCD only)", () => {
    const zip = makeZip([]);
    expect(inspect(zip)).toMatchObject({
      ok: true,
      detectedMime: "application/zip",
      meta: { zipEntries: 0, zipUncompressedBytes: 0 },
    });
  });

  it("accepts benign filenames containing '..' inside segments and dotfiles", () => {
    const zip = makeZip([
      { name: "notes..v2/report..final.txt" },
      { name: ".well-known/security.txt" },
    ]);
    expect(codeOf(inspect(zip))).toBe("OK");
  });

  it("handles archives with a comment containing fake EOCD signature bytes", () => {
    const zip = makeZip([{ name: "ok.txt" }], { comment: "fake PK\u0005\u0006 inside comment" });
    expect(codeOf(inspect(zip))).toBe("OK");
  });

  it("works on a subarray with non-zero byteOffset", () => {
    const sub = embedAt(makeZip([{ name: "sub.txt", data: utf8("abc") }]), 19);
    expect(inspect(sub)).toMatchObject({
      ok: true,
      meta: { zipEntries: 1, zipUncompressedBytes: 3 },
    });
  });
});

describe("ZIP — Zip Slip / path traversal", () => {
  it.each([
    ["relative parent ../../.env", "../../.env"],
    ["nested parent a/b/../../../etc/passwd", "a/b/../../../etc/passwd"],
    ["backslash parent ..\\..\\win.ini", "..\\..\\win.ini"],
    ["trailing .. segment", "dir/.."],
    ["leading slash /etc/passwd", "/etc/passwd"],
    ["leading backslash \\Windows\\system.ini", "\\Windows\\system.ini"],
    ["Windows drive C:\\boot.ini", "C:\\boot.ini"],
    ["Windows drive lowercase d:secret.txt", "d:secret.txt"],
    ["null byte in filename", "safe.txt\0.sh"],
  ])("rejects %s with ZIP_PATH_TRAVERSAL", (_label, name) => {
    const zip = makeZip([{ name }]);
    expect(inspect(zip)).toMatchObject({
      ok: false,
      code: "ZIP_PATH_TRAVERSAL",
      detectedMime: "application/zip",
    });
  });

  it("allows traversal paths only when blockPathTraversal is explicitly false", () => {
    const zip = makeZip([{ name: "../../.env" }]);
    expect(codeOf(inspect(zip, { blockPathTraversal: false }))).toBe("OK");
  });
});

describe("ZIP — zip bombs, uncompressed size & entry caps", () => {
  it("rejects high per-entry compression ratio with ZIP_BOMB_RATIO", () => {
    const bomb = makeZip([
      {
        name: "zeros.bin",
        data: new Uint8Array(32),
        compressedSize: 32,
        uncompressedSize: 1_000_000, // ratio 31,250 > 100
        method: 8,
      },
    ]);
    expect(inspect(bomb)).toMatchObject({
      ok: false,
      code: "ZIP_BOMB_RATIO",
      detectedMime: "application/zip",
    });
  });

  it("rejects zero compressedSize with positive uncompressedSize as ZIP_BOMB_RATIO", () => {
    const bomb = makeZip([
      { name: "impossible.bin", data: new Uint8Array(0), compressedSize: 0, uncompressedSize: 128 },
    ]);
    expect(codeOf(inspect(bomb))).toBe("ZIP_BOMB_RATIO");
  });

  it("does not false-positive on tiny entries (<4 KiB) with high deflate ratio", () => {
    const small = makeZip([
      {
        name: "tiny.json",
        data: new Uint8Array(10),
        compressedSize: 10,
        uncompressedSize: 2048,
        method: 8,
      },
    ]);
    expect(codeOf(inspect(small))).toBe("OK");
  });

  it("rejects aggregate ratio bombs across multiple entries when total > 4 KiB", () => {
    // Each entry is 3000 bytes (<= 4096 individually), compressed to 10 bytes (ratio 300).
    // Aggregate is 6000 uncompressed / 20 compressed => ratio 300 > 100.
    const bomb = makeZip([
      {
        name: "a.txt",
        data: new Uint8Array(10),
        compressedSize: 10,
        uncompressedSize: 3000,
        method: 8,
      },
      {
        name: "b.txt",
        data: new Uint8Array(10),
        compressedSize: 10,
        uncompressedSize: 3000,
        method: 8,
      },
    ]);
    expect(codeOf(inspect(bomb))).toBe("ZIP_BOMB_RATIO");
  });

  it("rejects archives exceeding maxUncompressedBytes with ZIP_UNCOMPRESSED_TOO_LARGE", () => {
    const huge = makeZip([
      {
        name: "big1.bin",
        data: new Uint8Array(16),
        compressedSize: 30 * 1024 * 1024,
        uncompressedSize: 30 * 1024 * 1024,
      },
      {
        name: "big2.bin",
        data: new Uint8Array(16),
        compressedSize: 25 * 1024 * 1024,
        uncompressedSize: 25 * 1024 * 1024,
      },
    ]);
    expect(inspect(huge)).toMatchObject({
      ok: false,
      code: "ZIP_UNCOMPRESSED_TOO_LARGE",
      detectedMime: "application/zip",
    });
  });

  it("rejects archives exceeding maxEntries with ZIP_TOO_MANY_ENTRIES", () => {
    const many = makeZip([
      { name: "1.txt" },
      { name: "2.txt" },
      { name: "3.txt" },
      { name: "4.txt" },
    ]);
    expect(inspect(many, { maxEntries: 3 })).toMatchObject({
      ok: false,
      code: "ZIP_TOO_MANY_ENTRIES",
      details: { entries: 4, maxEntries: 3 },
    });
  });
});

describe("ZIP — encrypted entries & nested archives", () => {
  it.each([
    ["traditional PKWARE encryption bit 0", { flags: 0x0001 }],
    ["strong encryption bit 6", { flags: 0x0040 }],
    ["WinZip AES method 99", { method: 99 }],
  ])("rejects %s with ZIP_ENCRYPTED_ENTRY", (_label, spec) => {
    const zip = makeZip([{ name: "secret.txt", ...spec }]);
    expect(codeOf(inspect(zip))).toBe("ZIP_ENCRYPTED_ENTRY");
    expect(codeOf(inspect(zip, { blockEncrypted: false }))).toBe("OK");
  });

  it.each([
    "inner.zip",
    "nested/BACKUP.ZIP",
    "archive.tar",
    "dump.sql.gz",
    "release.tgz",
    "part1.rar",
    "secret.7z",
    "plugin.jar",
    "app.apk",
  ])("rejects nested archive %s with ZIP_NESTED_ARCHIVE", (name) => {
    const zip = makeZip([{ name }]);
    expect(codeOf(inspect(zip))).toBe("ZIP_NESTED_ARCHIVE");
    expect(codeOf(inspect(zip, { blockNestedArchives: false }))).toBe("OK");
  });
});

describe("ZIP — malformed / ZIP64 / fail-closed edge cases", () => {
  it.each([
    ["missing EOCD", concat([0x50, 0x4b, 0x03, 0x04], new Uint8Array(40))],
    ["truncated EOCD (<22 bytes)", concat([0x50, 0x4b, 0x05, 0x06], new Uint8Array(10))],
    ["commentLength mismatch (trailing bytes after EOCD)", concat(makeZip([]), [0xaa, 0xbb])],
    ["commentLength past EOF", makeZip([], { eocd: { commentLength: 10 } })],
    ["out-of-bounds cdOffset", makeZip([{ name: "a.txt" }], { eocd: { cdOffset: 99999 } })],
    ["out-of-bounds cdSize", makeZip([{ name: "a.txt" }], { eocd: { cdSize: 99999 } })],
    [
      "ZIP64 totalEntries sentinel 0xFFFF",
      makeZip([{ name: "a.txt" }], { eocd: { totalEntries: 0xffff, diskEntries: 0xffff } }),
    ],
    [
      "ZIP64 cdSize sentinel 0xFFFFFFFF",
      makeZip([{ name: "a.txt" }], { eocd: { cdSize: 0xffffffff } }),
    ],
    [
      "ZIP64 cdOffset sentinel 0xFFFFFFFF",
      makeZip([{ name: "a.txt" }], { eocd: { cdOffset: 0xffffffff } }),
    ],
    ["multi-disk archive", makeZip([{ name: "a.txt" }], { eocd: { diskNumber: 1 } })],
    [
      "entry count mismatch in EOCD",
      makeZip([{ name: "a.txt" }], { eocd: { totalEntries: 2, diskEntries: 2 } }),
    ],
    ["empty entry filename", makeZip([{ name: "" }])],
    [
      "ZIP64 entry uncompressedSize 0xFFFFFFFF",
      makeZip([{ name: "a.txt", uncompressedSize: 0xffffffff }]),
    ],
  ])("rejects %s with MALFORMED_FILE", (_label, bytes) => {
    expect(codeOf(inspect(bytes))).toBe("MALFORMED_FILE");
  });

  it("rejects corrupted central directory signature with MALFORMED_FILE", () => {
    const zip = makeZip([{ name: "a.txt" }]).slice();
    // Corrupt CD signature (starts right after local header + name(5) + data(5) = 40)
    zip.set(u32le(0xdeadbeef), 40);
    expect(codeOf(inspect(zip))).toBe("MALFORMED_FILE");
  });

  it("rejects central directory entry pointing to invalid local header", () => {
    const zip = makeZip([{ name: "a.txt" }]).slice();
    // Local header offset field inside CD header is at cdStart(40) + 42 = 82
    zip.set(u32le(2), 82);
    expect(codeOf(inspect(zip))).toBe("MALFORMED_FILE");
  });

  it("rejects non-empty cdSize when totalEntries is 0", () => {
    const bad = concat(
      new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0, 0, 0, 0]),
      u32le(0x06054b50),
      u16le(0),
      u16le(0),
      u16le(0),
      u16le(0),
      u32le(4),
      u32le(0),
      u16le(0),
    );
    expect(codeOf(inspect(bad))).toBe("MALFORMED_FILE");
  });
});

describe("ZIP — Central Directory vs Local File Header consistency", () => {
  it.each([
    ["filename mismatch", { name: "a.txt", localName: "b.txt" }],
    ["compressed size mismatch", { name: "a.txt", localCompressedSize: 4 }],
    ["uncompressed size mismatch", { name: "a.txt", localUncompressedSize: 999 }],
    ["compression method mismatch", { name: "a.txt", localMethod: 8 }],
    ["encryption flag only in LFH", { name: "a.txt", localFlags: 0x0001 }],
    ["strong-encryption flag only in LFH", { name: "a.txt", localFlags: 0x0040 }],
    [
      "data-descriptor LFH sizes neither 0 nor CD values",
      { name: "a.txt", dataDescriptor: true, localCompressedSize: 3 },
    ],
  ])("rejects %s with MALFORMED_FILE", (_label, spec) => {
    expect(codeOf(inspect(makeZip([spec])))).toBe("MALFORMED_FILE");
  });

  it("accepts entries using a Data Descriptor (GP bit 3) with zeroed LFH sizes", () => {
    const zip = makeZip([{ name: "streamed.txt", dataDescriptor: true }, { name: "next.txt" }]);
    expect(inspect(zip)).toMatchObject({
      ok: true,
      meta: { zipEntries: 2, zipUncompressedBytes: 10 },
    });
  });

  it("rejects an orphan local file header at offset 0 that no CD entry references", () => {
    const hidden = makeZip([{ name: "evil.php" }]).subarray(0, 30 + 8 + 5);
    const zip = makeZip([{ name: "innocent.txt" }], { prefix: hidden });
    expect(inspect(zip)).toMatchObject({
      ok: false,
      code: "MALFORMED_FILE",
      message: expect.stringContaining("not referenced"),
    });
  });

  it("rejects an orphan local file header hidden between the entries and the CD", () => {
    const hidden = makeZip([{ name: "evil.php" }]).subarray(0, 30 + 8 + 5);
    expect(codeOf(inspect(makeZip([{ name: "innocent.txt" }], { beforeCd: hidden })))).toBe(
      "MALFORMED_FILE",
    );
  });

  it("rejects an inflated compressedSize that points past the central directory", () => {
    const zip = makeZip([{ name: "a.txt", compressedSize: 100_000, uncompressedSize: 5 }]);
    expect(codeOf(inspect(zip))).toBe("MALFORMED_FILE");
  });

  it("rejects a fake compressedSize used to hide the ratio, via the archive-size ratio", () => {
    // Declared ratio 2:1 looks harmless, but 2 MB from a ~100-byte archive is a bomb.
    const zip = makeZip([
      { name: "a.txt", compressedSize: 1_000_000, uncompressedSize: 2_000_000 },
    ]);
    expect(inspect(zip)).toMatchObject({
      ok: false,
      code: "ZIP_BOMB_RATIO",
      details: { archiveBytes: zip.length },
    });
  });

  it("rejects Fifield-style overlapping entries whose data covers the next entry", () => {
    const second = { name: "b.txt" };
    const secondLocalLength = 30 + second.name.length + 5;
    const zip = makeZip([
      { name: "a.txt", compressedSize: 5 + secondLocalLength, uncompressedSize: 5 },
      second,
    ]);
    expect(codeOf(inspect(zip))).toBe("ZIP_BOMB_RATIO");
  });

  it("rejects two CD entries sharing the same local header and data", () => {
    const zip = makeZip([{ name: "a.txt" }, { name: "a.txt", localHeaderOffset: 0 }]);
    expect(codeOf(inspect(zip))).toBe("ZIP_BOMB_RATIO");
  });
});

describe("ZIP — ZIP64 locator, extra fields & ambiguous EOCD", () => {
  const zip64Locator = concat(u32le(0x07064b50), u32le(0), u32le(0), u32le(0), u32le(1));

  it("rejects a ZIP64 EOCD locator between the CD and the EOCD (no sentinels)", () => {
    expect(codeOf(inspect(makeZip([{ name: "a.txt" }], { beforeEocd: zip64Locator })))).toBe(
      "MALFORMED_FILE",
    );
  });

  it("rejects a ZIP64 EOCD locator swallowed by an enlarged cdSize", () => {
    const plain = makeZip([{ name: "a.txt" }]);
    const cdSize = 46 + 5;
    const zip = makeZip([{ name: "a.txt" }], {
      beforeEocd: zip64Locator,
      eocd: { cdSize: cdSize + 20 },
    });
    expect(plain.length + 20).toBe(zip.length);
    expect(codeOf(inspect(zip))).toBe("MALFORMED_FILE");
  });

  it("rejects a ZIP64 extended-information extra field (0x0001)", () => {
    const extra = zipExtraField(0x0001, new Uint8Array(16));
    expect(codeOf(inspect(makeZip([{ name: "a.txt", cdExtra: extra }])))).toBe("MALFORMED_FILE");
    expect(codeOf(inspect(makeZip([{ name: "a.txt", localExtra: extra }])))).toBe("MALFORMED_FILE");
  });

  it("rejects a truncated extra-field record", () => {
    const truncated = concat(u16le(0xcafe), u16le(10), [1, 2]);
    expect(codeOf(inspect(makeZip([{ name: "a.txt", cdExtra: truncated }])))).toBe(
      "MALFORMED_FILE",
    );
  });

  it.each([
    ["CD", "cdExtra"],
    ["LFH", "localExtra"],
  ] as const)("rejects Info-ZIP Unicode Path traversal in the %s extra field", (_label, field) => {
    const zip = makeZip([{ name: "safe.txt", [field]: unicodePathExtra("../../evil.sh") }]);
    expect(inspect(zip)).toMatchObject({
      ok: false,
      code: "ZIP_PATH_TRAVERSAL",
      details: { entry: "../../evil.sh" },
    });
  });

  it("rejects a nested archive named only by the Info-ZIP Unicode Path", () => {
    const zip = makeZip([{ name: "safe.txt", cdExtra: unicodePathExtra("inner.zip") }]);
    expect(codeOf(inspect(zip))).toBe("ZIP_NESTED_ARCHIVE");
  });

  it("accepts a benign Info-ZIP Unicode Path and unknown extra fields", () => {
    const extra = concat(unicodePathExtra("zdjęcie.txt"), zipExtraField(0x5455, [1, 0, 0, 0, 0]));
    expect(
      codeOf(inspect(makeZip([{ name: "safe.txt", cdExtra: extra, localExtra: extra }]))),
    ).toBe("OK");
  });

  it("rejects an ambiguous archive with a second valid EOCD inside the comment", () => {
    const fakeEocd = makeZip([]);
    expect(fakeEocd.length).toBe(22);
    expect(codeOf(inspect(makeZip([{ name: "a.txt" }], { comment: fakeEocd })))).toBe(
      "MALFORMED_FILE",
    );
  });
});

describe("ZIP — symlink Zip Slip & nested archive name tricks", () => {
  const unixSymlink = { versionMadeBy: (3 << 8) | 20, externalAttributes: (0o120777 << 16) >>> 0 };

  it("rejects a Unix symlink entry (S_IFLNK) with ZIP_PATH_TRAVERSAL", () => {
    const zip = makeZip([{ name: "link", data: utf8("/etc/passwd"), ...unixSymlink }]);
    expect(inspect(zip)).toMatchObject({
      ok: false,
      code: "ZIP_PATH_TRAVERSAL",
      details: { symlink: true },
    });
    expect(codeOf(inspect(zip, { blockPathTraversal: false }))).toBe("OK");
  });

  it.each([0, 2, 5, 16, 19, 30])(
    "rejects a symlink entry whatever the host system (versionMadeBy host %i)",
    (host) => {
      const zip = makeZip([
        {
          name: "link",
          data: utf8("/etc/passwd"),
          versionMadeBy: (host << 8) | 20,
          externalAttributes: (0o120777 << 16) >>> 0,
        },
      ]);
      expect(inspect(zip)).toMatchObject({
        ok: false,
        code: "ZIP_PATH_TRAVERSAL",
        details: { symlink: true },
      });
    },
  );

  it("accepts regular Unix files and DOS/Windows attributes", () => {
    const regular = { versionMadeBy: (3 << 8) | 20, externalAttributes: (0o100644 << 16) >>> 0 };
    const directory = { versionMadeBy: (3 << 8) | 20, externalAttributes: (0o040755 << 16) >>> 0 };
    const windows = { versionMadeBy: (10 << 8) | 20, externalAttributes: 0x20 };
    expect(
      codeOf(
        inspect(
          makeZip([
            { name: "a.txt", ...regular },
            { name: "dir/", ...directory },
            { name: "b.txt", ...windows },
          ]),
        ),
      ),
    ).toBe("OK");
  });

  it.each(["bomb.zip.", "bomb.zip. ", "bomb.ZIP..", "inner.zip\\", "inner.7z/."])(
    "rejects nested archive with trailing noise %j",
    (name) => {
      expect(codeOf(inspect(makeZip([{ name }])))).toBe("ZIP_NESTED_ARCHIVE");
    },
  );
});
