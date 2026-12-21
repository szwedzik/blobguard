/**
 * Programmatic, tiny, synthetic byte fixtures. Nothing binary is committed;
 * every buffer is built from scratch here.
 */

const encoder = new TextEncoder();

/** Fixture byte arrays are always backed by a plain ArrayBuffer (valid BlobPart). */
export type Bytes = Uint8Array<ArrayBuffer>;

// ---------------------------------------------------------------------------
// Low-level byte helpers
// ---------------------------------------------------------------------------

export type ByteParts = ReadonlyArray<Uint8Array | ReadonlyArray<number> | string>;

/** Concatenate byte arrays, number arrays and (UTF-8) strings. */
export function concat(...parts: ByteParts): Bytes {
  const chunks = parts.map((p) =>
    typeof p === "string" ? encoder.encode(p) : p instanceof Uint8Array ? p : Uint8Array.from(p),
  );
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

export const utf8 = (text: string): Bytes => encoder.encode(text);

/** Encode a string as Latin-1 bytes (each char code must be <= 0xFF). */
export function latin1(text: string): Bytes {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i) & 0xff;
  return out;
}

export const u16be = (n: number): number[] => [(n >>> 8) & 0xff, n & 0xff];
export const u16le = (n: number): number[] => [n & 0xff, (n >>> 8) & 0xff];
export const u24le = (n: number): number[] => [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff];
export const u32be = (n: number): number[] => [
  (n >>> 24) & 0xff,
  (n >>> 16) & 0xff,
  (n >>> 8) & 0xff,
  n & 0xff,
];
export const u32le = (n: number): number[] => [
  n & 0xff,
  (n >>> 8) & 0xff,
  (n >>> 16) & 0xff,
  (n >>> 24) & 0xff,
];

let crcTable: Uint32Array | undefined;
export function crc32(bytes: Uint8Array): number {
  if (!crcTable) {
    crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      crcTable[n] = c >>> 0;
    }
  }
  let crc = 0xffffffff;
  for (const b of bytes) crc = (crcTable[(crc ^ b) & 0xff] as number) ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

function adler32(bytes: Uint8Array): number {
  let a = 1;
  let b = 0;
  for (const byte of bytes) {
    a = (a + byte) % 65521;
    b = (b + a) % 65521;
  }
  return ((b << 16) | a) >>> 0;
}

/** zlib stream using a single stored (uncompressed) deflate block. */
function zlibStored(data: Uint8Array): Bytes {
  return concat(
    [0x78, 0x01],
    [0x01],
    u16le(data.length),
    u16le(~data.length & 0xffff),
    data,
    u32be(adler32(data)),
  );
}

/** Place `bytes` inside a larger backing buffer at a non-zero byteOffset. */
export function embedAt(bytes: Uint8Array, offset = 17, padding = 23): Bytes {
  const backing = new Uint8Array(offset + bytes.length + padding).fill(0xaa);
  backing.set(bytes, offset);
  return backing.subarray(offset, offset + bytes.length);
}

// ---------------------------------------------------------------------------
// PNG
// ---------------------------------------------------------------------------

export function pngChunk(type: string, data: Uint8Array | ReadonlyArray<number> = []): Bytes {
  const body = concat(type, data);
  return concat(u32be(body.length - 4), body, u32be(crc32(body)));
}

export const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

export interface PngOptions {
  width?: number;
  height?: number;
  /** Override the IHDR payload entirely (e.g. wrong length). */
  ihdrData?: Uint8Array;
  /** Replace the IHDR chunk type (e.g. to make the first chunk not IHDR). */
  firstChunkType?: string;
  /** Extra chunks inserted between IHDR and IDAT. */
  extraChunks?: Uint8Array[];
  omitIend?: boolean;
  trailing?: Uint8Array;
}

/** APNG frame control (`fcTL`) chunk: 26-byte payload. */
export function fctlChunk(width: number, height: number, sequence = 0): Bytes {
  return pngChunk(
    "fcTL",
    concat(
      u32be(sequence),
      u32be(width),
      u32be(height),
      u32be(0),
      u32be(0),
      u16be(1),
      u16be(10),
      [0, 0],
    ),
  );
}

export function makePng(opts: PngOptions = {}): Bytes {
  const width = opts.width ?? 1;
  const height = opts.height ?? 1;
  const ihdr =
    opts.ihdrData ?? concat(u32be(width), u32be(height), [8 /* depth */, 2 /* RGB */, 0, 0, 0]);
  // A real, decodable 1x1 red scanline (filter byte 0 + RGB).
  const idat = zlibStored(Uint8Array.from([0, 0xff, 0, 0]));
  return concat(
    PNG_SIGNATURE,
    pngChunk(opts.firstChunkType ?? "IHDR", ihdr),
    ...(opts.extraChunks ?? []),
    pngChunk("IDAT", idat),
    opts.omitIend ? [] : pngChunk("IEND"),
    opts.trailing ?? [],
  );
}

// ---------------------------------------------------------------------------
// JPEG
// ---------------------------------------------------------------------------

export function jpegSegment(
  marker: number,
  payload: Uint8Array | ReadonlyArray<number> = [],
): Bytes {
  return concat([0xff, marker], u16be(payload.length + 2), payload);
}

export interface JpegOptions {
  width?: number;
  height?: number;
  /** SOF marker byte: 0xC0 (baseline), 0xC1 (extended), 0xC2 (progressive). */
  sof?: number;
  omitSof?: boolean;
  omitEoi?: boolean;
  /** Segments inserted after APP0 and before DQT/SOF. */
  extraSegments?: Uint8Array[];
  trailing?: Uint8Array;
}

export function makeJpeg(opts: JpegOptions = {}): Bytes {
  const width = opts.width ?? 1;
  const height = opts.height ?? 1;
  const app0 = jpegSegment(
    0xe0,
    concat("JFIF", [0x00, 0x01, 0x01, 0x00], u16be(1), u16be(1), [0, 0]),
  );
  const dqt = jpegSegment(0xdb, concat([0x00], new Uint8Array(64).fill(1)));
  const sof = jpegSegment(
    opts.sof ?? 0xc0,
    concat([8], u16be(height), u16be(width), [1, 0x01, 0x11, 0x00]),
  );
  const dht = jpegSegment(0xc4, concat([0x00, 1], new Uint8Array(15), [0x00]));
  const sos = jpegSegment(0xda, [1, 0x01, 0x00, 0x00, 0x3f, 0x00]);
  // Entropy-coded data incl. a stuffed 0xFF00 and a restart marker.
  const scan = [0x00, 0x12, 0xff, 0x00, 0x34, 0xff, 0xd0, 0x56];
  return concat(
    [0xff, 0xd8],
    app0,
    ...(opts.extraSegments ?? []),
    dqt,
    opts.omitSof ? [] : sof,
    dht,
    sos,
    scan,
    opts.omitEoi ? [] : [0xff, 0xd9],
    opts.trailing ?? [],
  );
}

// ---------------------------------------------------------------------------
// WebP
// ---------------------------------------------------------------------------

export function riffChunk(fourcc: string, data: Uint8Array | ReadonlyArray<number>): Bytes {
  const pad = data.length % 2 === 1 ? [0] : [];
  return concat(fourcc, u32le(data.length), data, pad);
}

export function riffWebp(...chunks: Uint8Array[]): Bytes {
  const body = concat("WEBP", ...chunks);
  return concat("RIFF", u32le(body.length), body);
}

export function vp8Payload(width: number, height: number): Bytes {
  const partitionSize = 10;
  // keyframe (bit0 = 0), version 0, show_frame (bit4 = 1), first partition size (bits 5..23)
  const tag = 0 | (0 << 1) | (1 << 4) | (partitionSize << 5);
  return concat(
    u24le(tag),
    [0x9d, 0x01, 0x2a],
    u16le(width & 0x3fff),
    u16le(height & 0x3fff),
    new Uint8Array(10),
  );
}

export function vp8lPayload(width: number, height: number): Bytes {
  const bits = ((width - 1) & 0x3fff) | (((height - 1) & 0x3fff) << 14) | (0 << 28) | (0 << 29);
  return concat([0x2f], u32le(bits >>> 0), new Uint8Array(6));
}

/** Animated WebP `ANMF` frame chunk: 16-byte frame header followed by `subChunks`. */
export function anmfChunk(width: number, height: number, ...subChunks: Uint8Array[]): Bytes {
  return riffChunk(
    "ANMF",
    concat(u24le(0), u24le(0), u24le(width - 1), u24le(height - 1), u24le(100), [0], ...subChunks),
  );
}

/** Animated WebP: VP8X canvas (animation flag) + ANIM + the given frames. */
export function makeAnimatedWebp(width: number, height: number, ...frames: Uint8Array[]): Bytes {
  const vp8x = concat([0x02, 0, 0, 0], u24le(width - 1), u24le(height - 1));
  return riffWebp(riffChunk("VP8X", vp8x), riffChunk("ANIM", new Uint8Array(6)), ...frames);
}

export function makeWebpVp8(opts: { width?: number; height?: number } = {}): Bytes {
  return riffWebp(riffChunk("VP8 ", vp8Payload(opts.width ?? 1, opts.height ?? 1)));
}

export function makeWebpVp8L(opts: { width?: number; height?: number } = {}): Bytes {
  return riffWebp(riffChunk("VP8L", vp8lPayload(opts.width ?? 1, opts.height ?? 1)));
}

export function makeWebpVp8X(
  opts: { width?: number; height?: number; flags?: number } = {},
): Bytes {
  const width = opts.width ?? 1;
  const height = opts.height ?? 1;
  const vp8x = concat([opts.flags ?? 0, 0, 0, 0], u24le(width - 1), u24le(height - 1));
  const innerW = Math.min(width, 16384);
  const innerH = Math.min(height, 16384);
  return riffWebp(riffChunk("VP8X", vp8x), riffChunk("VP8L", vp8lPayload(innerW, innerH)));
}

// ---------------------------------------------------------------------------
// GIF
// ---------------------------------------------------------------------------

export function makeGif(
  opts: {
    width?: number;
    height?: number;
    version?: "87a" | "89a";
    trailing?: Uint8Array;
    frames?: number;
  } = {},
): Bytes {
  const width = opts.width ?? 1;
  const height = opts.height ?? 1;
  const frame = concat(
    [0x2c],
    u16le(0),
    u16le(0),
    u16le(width),
    u16le(height),
    [0x00], // image descriptor
    [0x02, 0x02, 0x44, 0x01, 0x00], // LZW min code size + one sub-block + terminator
  );
  return concat(
    `GIF${opts.version ?? "89a"}`,
    u16le(width),
    u16le(height),
    [0x80, 0x00, 0x00], // global color table (2 entries), bg index, aspect
    [0x00, 0x00, 0x00, 0xff, 0xff, 0xff], // GCT
    ...Array.from({ length: opts.frames ?? 1 }, () => frame),
    [0x3b], // trailer
    opts.trailing ?? [],
  );
}

// ---------------------------------------------------------------------------
// ZIP
// ---------------------------------------------------------------------------

export interface ZipEntrySpec {
  name: string | Uint8Array;
  data?: Uint8Array;
  /** Declared sizes (default: actual data length). */
  compressedSize?: number;
  uncompressedSize?: number;
  /** 0 = stored, 8 = deflate. */
  method?: number;
  flags?: number;
  /** Central Directory `versionMadeBy` (default 20) and `externalFileAttributes` (default 0). */
  versionMadeBy?: number;
  externalAttributes?: number;
  /** Raw extra-field blocks for the Central Directory / Local File Header. */
  cdExtra?: Uint8Array;
  localExtra?: Uint8Array;
  /** Local File Header overrides (default: same as the Central Directory). */
  localName?: string;
  localFlags?: number;
  localMethod?: number;
  localCompressedSize?: number;
  localUncompressedSize?: number;
  /** Central Directory `localHeaderOffset` override. */
  localHeaderOffset?: number;
  /** Set GP bit 3, zero the LFH sizes and append a signed 16-byte Data Descriptor. */
  dataDescriptor?: boolean;
}

export interface ZipOptions {
  comment?: string | Uint8Array;
  /** Raw bytes placed before the first Local File Header (offsets account for them). */
  prefix?: Uint8Array;
  /** Raw bytes placed between the last entry and the Central Directory. */
  beforeCd?: Uint8Array;
  /** Raw bytes placed between the Central Directory and the EOCD. */
  beforeEocd?: Uint8Array;
  /** Raw overrides for EOCD fields. */
  eocd?: Partial<{
    diskNumber: number;
    cdDisk: number;
    diskEntries: number;
    totalEntries: number;
    cdSize: number;
    cdOffset: number;
    commentLength: number;
  }>;
}

export function makeZip(entries: ZipEntrySpec[], opts: ZipOptions = {}): Bytes {
  const prefix = opts.prefix ?? new Uint8Array(0);
  const locals: Uint8Array[] = [];
  const centrals: Uint8Array[] = [];
  let offset = prefix.length;

  for (const entry of entries) {
    const name = typeof entry.name === "string" ? utf8(entry.name) : entry.name;
    const localName = entry.localName === undefined ? name : utf8(entry.localName);
    const data = entry.data ?? utf8("hello");
    const csize = entry.compressedSize ?? data.length;
    const usize = entry.uncompressedSize ?? data.length;
    const method = entry.method ?? 0;
    const flags = (entry.flags ?? 0) | (entry.dataDescriptor ? 0x0008 : 0);
    const crc = crc32(data);
    const cdExtra = entry.cdExtra ?? new Uint8Array(0);
    const localExtra = entry.localExtra ?? new Uint8Array(0);
    const localSizeDefault = entry.dataDescriptor ? 0 : undefined;
    const descriptor = entry.dataDescriptor
      ? concat(u32le(0x08074b50), u32le(crc), u32le(csize), u32le(usize))
      : new Uint8Array(0);

    const local = concat(
      u32le(0x04034b50),
      u16le(20),
      u16le(entry.localFlags ?? flags),
      u16le(entry.localMethod ?? method),
      u16le(0),
      u16le(0x21),
      u32le(crc),
      u32le(entry.localCompressedSize ?? localSizeDefault ?? csize),
      u32le(entry.localUncompressedSize ?? localSizeDefault ?? usize),
      u16le(localName.length),
      u16le(localExtra.length),
      localName,
      localExtra,
      data,
      descriptor,
    );
    const central = concat(
      u32le(0x02014b50),
      u16le(entry.versionMadeBy ?? 20),
      u16le(20),
      u16le(flags),
      u16le(method),
      u16le(0),
      u16le(0x21),
      u32le(crc),
      u32le(csize),
      u32le(usize),
      u16le(name.length),
      u16le(cdExtra.length),
      u16le(0),
      u16le(0),
      u16le(0),
      u32le(entry.externalAttributes ?? 0),
      u32le(entry.localHeaderOffset ?? offset),
      name,
      cdExtra,
    );
    locals.push(local);
    centrals.push(central);
    offset += local.length;
  }

  const beforeCd = opts.beforeCd ?? new Uint8Array(0);
  const cdOffset = offset + beforeCd.length;
  const cd = concat(...centrals);
  const comment =
    typeof opts.comment === "string" || opts.comment === undefined
      ? utf8(opts.comment ?? "")
      : opts.comment;
  const e = opts.eocd ?? {};
  const eocd = concat(
    u32le(0x06054b50),
    u16le(e.diskNumber ?? 0),
    u16le(e.cdDisk ?? 0),
    u16le(e.diskEntries ?? entries.length),
    u16le(e.totalEntries ?? entries.length),
    u32le(e.cdSize ?? cd.length),
    u32le(e.cdOffset ?? cdOffset),
    u16le(e.commentLength ?? comment.length),
    comment,
  );
  return concat(prefix, ...locals, beforeCd, cd, opts.beforeEocd ?? [], eocd);
}

/** Build one ZIP extra-field record. */
export function zipExtraField(headerId: number, data: Uint8Array | ReadonlyArray<number>): Bytes {
  return concat(u16le(headerId), u16le(data.length), data);
}

/** Info-ZIP Unicode Path extra field (0x7075): version 1 + CRC-32 of the header name + UTF-8 path. */
export function unicodePathExtra(path: string, headerName = "safe.txt"): Bytes {
  return zipExtraField(0x7075, concat([1], u32le(crc32(utf8(headerName))), path));
}

// ---------------------------------------------------------------------------
// SVG
// ---------------------------------------------------------------------------

export const SVG_NS = 'xmlns="http://www.w3.org/2000/svg"';

export function svgText(
  inner = '<rect width="10" height="10" fill="red"/>',
  opts: { prolog?: string; attrs?: string } = {},
): string {
  const attrs = opts.attrs ?? `${SVG_NS} width="10" height="10" viewBox="0 0 10 10"`;
  return `${opts.prolog ?? ""}<svg ${attrs}>${inner}</svg>`;
}

export function makeSvg(inner?: string, opts: { prolog?: string; attrs?: string } = {}): Bytes {
  return utf8(svgText(inner, opts));
}

// ---------------------------------------------------------------------------
// PDF
// ---------------------------------------------------------------------------

export interface PdfOptions {
  /** Extra dictionary entries placed in the Catalog, e.g. "/OpenAction 4 0 R". */
  catalogExtra?: string;
  /** Extra raw objects appended after the page (numbered from 4). */
  extraObjects?: string[];
  /** Junk placed before `%PDF-`. */
  prefix?: string;
  omitEof?: boolean;
  trailing?: string;
  version?: string;
}

export function makePdf(opts: PdfOptions = {}): Bytes {
  const prefix = opts.prefix ?? "";
  let body = `%PDF-${opts.version ?? "1.4"}\n`;
  const objects = [
    `<< /Type /Catalog /Pages 2 0 R${opts.catalogExtra ? " " + opts.catalogExtra : ""} >>`,
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 10 10] >>",
    ...(opts.extraObjects ?? []),
  ];
  const offsets: number[] = [];
  objects.forEach((obj, i) => {
    offsets.push(prefix.length + body.length);
    body += `${i + 1} 0 obj\n${obj}\nendobj\n`;
  });
  const xrefOffset = prefix.length + body.length;
  body += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (const off of offsets) body += `${String(off).padStart(10, "0")} 00000 n \n`;
  body += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n`;
  if (!opts.omitEof) body += "%%EOF\n";
  return latin1(prefix + body + (opts.trailing ?? ""));
}
