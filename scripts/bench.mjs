/**
 * Reproducible throughput benchmark for blobguard's built universal bundle (`dist/index.js`).
 *
 * Run with: `npm run build && npm run bench`
 * Asserts every benign fixture returns `ok: true` so the benchmark never measures a fast-reject.
 */

import { performance } from "node:perf_hooks";
import { createGuard } from "../dist/index.js";

const encoder = new TextEncoder();

const CRC32_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let bit = 0; bit < 8; bit++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC32_TABLE[i] = c >>> 0;
}

function crc32(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function concatBytes(parts) {
  let total = 0;
  for (const part of parts) total += part.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

function makePngChunk(type, data) {
  const typeBytes = encoder.encode(type);
  const body = concatBytes([typeBytes, data]);
  const chunk = new Uint8Array(12 + data.byteLength);
  const view = new DataView(chunk.buffer);
  view.setUint32(0, data.byteLength, false);
  chunk.set(body, 4);
  view.setUint32(8 + data.byteLength, crc32(body), false);
  return chunk;
}

function makePng(width, height, idatSize = 1) {
  const signature = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = new Uint8Array(13);
  const view = new DataView(ihdr.buffer);
  view.setUint32(0, width, false);
  view.setUint32(4, height, false);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  return concatBytes([
    signature,
    makePngChunk("IHDR", ihdr),
    makePngChunk("IDAT", new Uint8Array(idatSize)),
    makePngChunk("IEND", new Uint8Array(0)),
  ]);
}

function makeJpeg(width, height, scanBytes = new Uint8Array([0x00])) {
  const sof = new Uint8Array([
    0xff,
    0xc0,
    0x00,
    0x0b,
    0x08,
    (height >>> 8) & 0xff,
    height & 0xff,
    (width >>> 8) & 0xff,
    width & 0xff,
    0x01,
    0x01,
    0x11,
    0x00,
  ]);
  const sos = new Uint8Array([0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00]);
  return concatBytes([
    new Uint8Array([0xff, 0xd8]),
    sof,
    sos,
    scanBytes,
    new Uint8Array([0xff, 0xd9]),
  ]);
}

function makeWebpVp8(width, height) {
  const out = new Uint8Array(30);
  const view = new DataView(out.buffer);
  out.set(encoder.encode("RIFF"), 0);
  view.setUint32(4, 22, true);
  out.set(encoder.encode("WEBP"), 8);
  out.set(encoder.encode("VP8 "), 12);
  view.setUint32(16, 10, true);
  out.set([0x00, 0x00, 0x00, 0x9d, 0x01, 0x2a], 20);
  view.setUint16(26, width, true);
  view.setUint16(28, height, true);
  return out;
}

function makeGif(width, height, subBlockCount = 0) {
  const header = new Uint8Array(24);
  const view = new DataView(header.buffer);
  header.set(encoder.encode("GIF89a"), 0);
  view.setUint16(6, width, true);
  view.setUint16(8, height, true);
  header[13] = 0x2c; // image descriptor
  view.setUint16(18, width, true);
  view.setUint16(20, height, true);
  header[23] = 0x02; // LZW minimum code size
  const blocks = new Uint8Array(subBlockCount * 256);
  for (let i = 0; i < subBlockCount; i++) blocks[i * 256] = 255;
  return concatBytes([header, blocks, new Uint8Array([0x00, 0x3b])]);
}

function makePdfWithBinaryStream(sizeBytes) {
  const body = new Uint8Array(sizeBytes);
  for (let i = 0; i < body.length; i++) body[i] = (i * 131 + 17) & 0xff;
  const head = encoder.encode(`%PDF-1.7\n1 0 obj\n<< /Length ${sizeBytes} >>\nstream\n`);
  const tail = encoder.encode("\nendstream\nendobj\n%%EOF\n");
  return concatBytes([head, body, tail]);
}

function makeZip(entryCount) {
  const payload = encoder.encode("hello");
  const payloadCrc = crc32(payload);
  const localParts = [];
  const centralParts = [];
  let localOffset = 0;

  for (let i = 0; i < entryCount; i++) {
    const name = encoder.encode(`dir/sub/file-${i}.txt`);
    const localHeader = new Uint8Array(30 + name.length);
    const lView = new DataView(localHeader.buffer);
    lView.setUint32(0, 0x04034b50, true);
    lView.setUint16(4, 20, true);
    lView.setUint32(14, payloadCrc, true);
    lView.setUint32(18, payload.length, true);
    lView.setUint32(22, payload.length, true);
    lView.setUint16(26, name.length, true);
    localHeader.set(name, 30);
    localParts.push(localHeader, payload);

    const centralHeader = new Uint8Array(46 + name.length);
    const cView = new DataView(centralHeader.buffer);
    cView.setUint32(0, 0x02014b50, true);
    cView.setUint16(4, 20, true);
    cView.setUint16(6, 20, true);
    cView.setUint32(16, payloadCrc, true);
    cView.setUint32(20, payload.length, true);
    cView.setUint32(24, payload.length, true);
    cView.setUint16(28, name.length, true);
    cView.setUint32(42, localOffset, true);
    centralHeader.set(name, 46);
    centralParts.push(centralHeader);

    localOffset += localHeader.length + payload.length;
  }

  const centralDir = concatBytes(centralParts);
  const eocd = new Uint8Array(22);
  const eView = new DataView(eocd.buffer);
  eView.setUint32(0, 0x06054b50, true);
  eView.setUint16(8, entryCount, true);
  eView.setUint16(10, entryCount, true);
  eView.setUint32(12, centralDir.length, true);
  eView.setUint32(16, localOffset, true);
  return concatBytes([...localParts, centralDir, eocd]);
}

const guard = createGuard({
  maxBytes: 25 * 1024 * 1024,
  allow: [
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
    "image/svg+xml",
    "application/zip",
    "application/pdf",
  ],
  zip: { maxEntries: 5000, maxUncompressedBytes: 500 * 1024 * 1024 },
});

const jpegScan = new Uint8Array(5 * 1024 * 1024);
for (let i = 0; i < jpegScan.length; i++) jpegScan[i] = (i * 73 + 11) % 250; // no 0xFF

const svgPath =
  '<path d="M10 10 L90 90 Z" fill="#123456" stroke="#654321" stroke-width="2" opacity="0.8"/>\n';
const svgPathCount = Math.floor((1024 * 1024) / svgPath.length);
const svgCssRule = ".cls { fill: #fff; stroke: #000; opacity: 0.5; }\n";

const cases = [
  ["PNG 100x100 (minimal)", makePng(100, 100), "a.png", 2000],
  ["JPEG 100x100 (minimal)", makeJpeg(100, 100), "a.jpg", 2000],
  ["WebP 100x100 (minimal)", makeWebpVp8(100, 100), "a.webp", 2000],
  ["GIF 100x100 (minimal)", makeGif(100, 100), "a.gif", 2000],
  ["PNG 5 MB (1920x1080)", makePng(1920, 1080, 5 * 1024 * 1024), "photo.png", 200],
  ["GIF 5 MB (20k sub-blocks)", makeGif(800, 600, 20_000), "anim.gif", 200],
  ["JPEG 5 MB (entropy scan)", makeJpeg(1920, 1080, jpegScan), "photo.jpg", 200],
  ["PDF 5 MB (binary stream)", makePdfWithBinaryStream(5 * 1024 * 1024), "doc.pdf", 20],
  [
    "SVG 1 MB (typical paths)",
    encoder.encode(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">\n${svgPath.repeat(svgPathCount)}</svg>`,
    ),
    "icon.svg",
    20,
  ],
  [
    "SVG 1 MB (&# storm)",
    encoder.encode(
      `<svg xmlns="http://www.w3.org/2000/svg"><text title="${"&#".repeat(500_000)}">x</text></svg>`,
    ),
    "storm.svg",
    20,
  ],
  [
    "SVG 1 MB (<style> CSS)",
    encoder.encode(
      `<svg xmlns="http://www.w3.org/2000/svg"><style>${svgCssRule.repeat(20_000)}</style></svg>`,
    ),
    "css.svg",
    20,
  ],
  ["ZIP 1000 entries", makeZip(1000), "archive.zip", 50],
];

for (const [name, bytes, filename, iterations] of cases) {
  const warmupCount = Math.min(20, iterations);
  for (let i = 0; i < warmupCount; i++) {
    const verdict = guard.inspect(bytes, { filename });
    if (!verdict.ok) {
      throw new Error(
        `Benchmark fixture "${name}" unexpectedly rejected: ${verdict.code} (${verdict.message})`,
      );
    }
  }
  const startMs = performance.now();
  for (let i = 0; i < iterations; i++) guard.inspect(bytes, { filename });
  const elapsedMs = performance.now() - startMs;
  const perOpUs = (elapsedMs / iterations) * 1000;
  const mbPerSec = (bytes.byteLength * iterations) / (1024 * 1024) / (elapsedMs / 1000);
  console.log(
    `${name.padEnd(28)} ${String((bytes.byteLength / 1024).toFixed(1)).padStart(7)} KB | ` +
      `${perOpUs.toFixed(1).padStart(8)} us/op | ${mbPerSec.toFixed(0).padStart(7)} MB/s`,
  );
}
