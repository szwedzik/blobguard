<script setup>
import { computed, onMounted, ref } from "vue";
import { withBase } from "vitepress";
import { createGuard } from "blobguard";

const VERSION = __BLOBGUARD_VERSION__;

const ALL_MIMES = [
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/gif",
  "application/zip",
  "image/svg+xml",
  "application/pdf",
];

const INSTALL_CMDS = [
  { id: "npm", cmd: "npm install blobguard" },
  { id: "pnpm", cmd: "pnpm add blobguard" },
  { id: "yarn", cmd: "yarn add blobguard" },
  { id: "bun", cmd: "bun add blobguard" },
];

const FEATURES = [
  {
    num: "01",
    title: "Zero Runtime Dependencies",
    desc: "Every magic-byte sniffer, binary header parser, and token scanner is hand-written in TypeScript on Uint8Array and DataView.",
  },
  {
    num: "02",
    title: "Universal Runtime",
    desc: "Runs identically in Node.js 18+, Bun, Deno, Cloudflare Workers, and browsers with zero node:* imports in the root entrypoint.",
  },
  {
    num: "03",
    title: "Fail-Closed & Bounded",
    desc: "Rejects malformed headers, truncated files, ZIP64 structures, invalid UTF-8, and looping segments under strict iteration caps with zero backtracking regexes.",
  },
  {
    num: "04",
    title: "Pre-Read Size Gates",
    desc: "inspectBlob checks blob.size before calling arrayBuffer(), and blobguard/node checks the size on the open file handle (refusing symlinks) before reading files on disk.",
  },
  {
    num: "05",
    title: "Pooled Buffer Safe",
    desc: "Every DataView wraps strictly (bytes.buffer, bytes.byteOffset, bytes.byteLength) so subarray slices and pooled Node Buffers stay isolated.",
  },
  {
    num: "06",
    title: "Full TypeScript & TSDoc",
    desc: "Ships dual ESM/CJS builds with .d.ts/.d.cts declarations, named sub-policies, readonly allowlists, and discriminated verdict narrowing.",
  },
];

const FORMATS = [
  {
    name: "PNG / APNG",
    sig: "89 50 4E 47",
    threats: "Pixel floods, APNG fcTL & cumulative caps, duplicate IHDR, trailing polyglots",
    policy: "image.*",
  },
  {
    name: "JPEG",
    sig: "FF D8 FF",
    threats: "Multi-SOFn floods, looping segments, missing SOS/EOI, trailing polyglots",
    policy: "image.*",
  },
  {
    name: "WebP",
    sig: "RIFF….WEBP",
    threats: "VP8 / VP8L / VP8X & nested ANMF bitstream floods, animation caps",
    policy: "image.*",
  },
  {
    name: "GIF",
    sig: "GIF87a / 89a",
    threats: "Screen & frame floods, cumulative animation caps, corrupt blocks",
    policy: "image.*",
  },
  {
    name: "ZIP",
    sig: "50 4B 03 04",
    threats: "Ratio & Fifield overlap bombs, Zip Slip, symlinks, 0x7075, ZIP64, CD/LFH drift",
    policy: "zip.*",
  },
  {
    name: "SVG",
    sig: "UTF-8 <svg",
    threats: "Active tags/handlers, XSLT, non-raster data:, XXE/DTD, external URLs, CSS escapes",
    policy: "svg.*",
  },
  {
    name: "PDF",
    sig: "%PDF-X.Y",
    threats: "Hex-escaped /JS, /JavaScript, /OpenAction, /Launch, /EF, /XFA, /Encrypt & 12 more",
    policy: "pdf.*",
  },
];

const encoder = new TextEncoder();

function concat(...parts) {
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

const u16le = (n) => [n & 0xff, (n >>> 8) & 0xff];
const u32be = (n) => [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
const u32le = (n) => [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff];

let crcTable;
function crc32(bytes) {
  if (!crcTable) {
    crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      crcTable[n] = c >>> 0;
    }
  }
  let crc = 0xffffffff;
  for (const b of bytes) crc = crcTable[(crc ^ b) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data = []) {
  const body = concat(type, data);
  return concat(u32be(body.length - 4), body, u32be(crc32(body)));
}

function makePng(width, height) {
  const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  const ihdr = concat(u32be(width), u32be(height), [8, 2, 0, 0, 0]);
  const idat = [
    0x78, 0x01, 0x01, 0x04, 0x00, 0xfb, 0xff, 0x00, 0xff, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00,
  ];
  return concat(sig, pngChunk("IHDR", ihdr), pngChunk("IDAT", idat), pngChunk("IEND"));
}

function makeZipSingle(entryName, dataBytes) {
  const name = encoder.encode(entryName);
  const crc = crc32(dataBytes);
  const local = concat(
    u32le(0x04034b50),
    u16le(20),
    u16le(0),
    u16le(0),
    u16le(0),
    u16le(0x21),
    u32le(crc),
    u32le(dataBytes.length),
    u32le(dataBytes.length),
    u16le(name.length),
    u16le(0),
    name,
    dataBytes,
  );
  const central = concat(
    u32le(0x02014b50),
    u16le(20),
    u16le(20),
    u16le(0),
    u16le(0),
    u16le(0),
    u16le(0x21),
    u32le(crc),
    u32le(dataBytes.length),
    u32le(dataBytes.length),
    u16le(name.length),
    u16le(0),
    u16le(0),
    u16le(0),
    u16le(0),
    u32le(0),
    u32le(0),
    name,
  );
  const eocd = concat(
    u32le(0x06054b50),
    u16le(0),
    u16le(0),
    u16le(1),
    u16le(1),
    u32le(central.length),
    u32le(local.length),
    u16le(0),
  );
  return {
    bytes: concat(local, central, eocd),
    cdNameStart: local.length + 46,
    cdNameEnd: local.length + 46 + name.length,
  };
}

function makePdf(catalogExtra) {
  let body = "%PDF-1.4\n";
  const objects = [
    `<< /Type /Catalog /Pages 2 0 R ${catalogExtra} >>`,
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 10 10] >>",
  ];
  const offsets = [];
  objects.forEach((obj, i) => {
    offsets.push(body.length);
    body += `${i + 1} 0 obj\n${obj}\nendobj\n`;
  });
  const xref = body.length;
  body += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (const off of offsets) body += `${String(off).padStart(10, "0")} 00000 n \n`;
  body += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return encoder.encode(body);
}

function indexOfSub(haystack, needle) {
  for (let i = 0; i <= haystack.length - needle.length; i++) {
    let match = true;
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) {
        match = false;
        break;
      }
    }
    if (match) return i;
  }
  return -1;
}

const SAMPLES = [
  (() => {
    const bytes = makePng(65535, 65535);
    return {
      key: "png-flood",
      filename: "flood.png",
      declaredMime: "image/png",
      bytes,
      windowStart: 0,
      windowLen: 64,
      highlights: [{ start: 16, end: 24 }],
      annotation: "offset 0x10..0x17 · IHDR declares 65535×65535 (4.29B px > 25M cap)",
    };
  })(),
  (() => {
    const zip = makeZipSingle("../../.env", encoder.encode("SECRET=1"));
    const winStart = Math.max(0, Math.floor(zip.cdNameStart / 16) * 16 - 16);
    return {
      key: "zip-slip",
      filename: "bundle.zip",
      declaredMime: "application/zip",
      bytes: zip.bytes,
      windowStart: winStart,
      windowLen: 64,
      highlights: [{ start: zip.cdNameStart, end: zip.cdNameEnd }],
      annotation: `offset 0x${zip.cdNameStart.toString(16)}..0x${(zip.cdNameEnd - 1).toString(16)} · Central Directory entry "../../.env" escapes target dir`,
    };
  })(),
  (() => {
    const svg =
      '<svg xmlns="http://www.w3.org/2000/svg"><a href="&#x6a;avascript:alert(1)"><rect/></a></svg>';
    const bytes = encoder.encode(svg);
    const needle = encoder.encode("&#x6a;avascript:");
    const start = indexOfSub(bytes, needle);
    return {
      key: "svg-xss",
      filename: "icon.svg",
      declaredMime: "image/svg+xml",
      bytes,
      windowStart: 32,
      windowLen: 64,
      highlights: [{ start, end: start + needle.length }],
      annotation: `offset 0x${start.toString(16)}..0x${(start + needle.length - 1).toString(16)} · entity-decoded URI resolves to active javascript: scheme`,
    };
  })(),
  (() => {
    const bytes = makePdf("/J#61vaScript << >>");
    const needle = encoder.encode("/J#61vaScript");
    const start = indexOfSub(bytes, needle);
    return {
      key: "pdf-js",
      filename: "invoice.pdf",
      declaredMime: "application/pdf",
      bytes,
      windowStart: 16,
      windowLen: 64,
      highlights: [{ start, end: start + needle.length }],
      annotation: `offset 0x${start.toString(16)}..0x${(start + needle.length - 1).toString(16)} · #61 decodes to 'a', matching blocked /JavaScript token`,
    };
  })(),
  (() => {
    const bytes = makePng(16, 16);
    return {
      key: "png-valid",
      filename: "avatar.png",
      declaredMime: "image/png",
      bytes,
      windowStart: 0,
      windowLen: 64,
      highlights: [
        { start: 0, end: 8 },
        { start: 16, end: 24 },
      ],
      annotation: "offset 0x00..0x07 valid PNG signature · 0x10..0x17 IHDR 16×16 (256 px)",
    };
  })(),
];

const guard = createGuard({ maxBytes: 25 * 1024 * 1024, allow: ALL_MIMES });

const activeKey = ref("png-flood");
const installId = ref("npm");
const copied = ref(false);
const elapsedLabel = ref("");

const activeSample = computed(() => SAMPLES.find((s) => s.key === activeKey.value) ?? SAMPLES[0]);
const verdict = ref(
  guard.inspect(SAMPLES[0].bytes, {
    filename: SAMPLES[0].filename,
    declaredMime: SAMPLES[0].declaredMime,
  }),
);

function isHighlighted(offset, highlights) {
  return highlights.some((h) => offset >= h.start && offset < h.end);
}

const hexRows = computed(() => {
  const sample = activeSample.value;
  const end = Math.min(sample.bytes.length, sample.windowStart + sample.windowLen);
  const rows = [];
  for (let rowOffset = sample.windowStart; rowOffset < end; rowOffset += 16) {
    const cells = [];
    for (let i = 0; i < 16; i++) {
      const idx = rowOffset + i;
      if (idx < sample.bytes.length) {
        const b = sample.bytes[idx];
        cells.push({
          idx,
          hex: b.toString(16).padStart(2, "0").toUpperCase(),
          ch: b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".",
          hl: isHighlighted(idx, sample.highlights),
          empty: false,
        });
      } else {
        cells.push({ idx, hex: "  ", ch: " ", hl: false, empty: true });
      }
    }
    rows.push({
      addr: rowOffset.toString(16).padStart(4, "0"),
      cells,
    });
  }
  return rows;
});

const activeInstallCmd = computed(
  () => INSTALL_CMDS.find((c) => c.id === installId.value)?.cmd ?? INSTALL_CMDS[0].cmd,
);

function selectSample(key) {
  const sample = SAMPLES.find((s) => s.key === key) ?? SAMPLES[0];
  const t0 = performance.now();
  const result = guard.inspect(sample.bytes, {
    filename: sample.filename,
    declaredMime: sample.declaredMime,
  });
  const dt = performance.now() - t0;
  activeKey.value = sample.key;
  verdict.value = result;
  elapsedLabel.value = `${dt.toFixed(2)} ms`;
}

async function copyInstall() {
  try {
    await navigator.clipboard.writeText(activeInstallCmd.value);
    copied.value = true;
    setTimeout(() => {
      copied.value = false;
    }, 1400);
  } catch {
    copied.value = false;
  }
}

onMounted(() => {
  selectSample(activeKey.value);
});
</script>

<template>
  <div class="hp">
    <!-- Asymmetric Split Hero -->
    <section class="hp-hero">
      <div class="hp-hero__copy">
        <div class="hp-eyebrow">
          BLOBGUARD ·
          <a
            class="hp-eyebrow__ver"
            :href="`https://github.com/szwedzik/blobguard/releases/tag/v${VERSION}`"
            target="_blank"
            rel="noreferrer"
            >v{{ VERSION }}</a
          >
          · ZERO DEPENDENCIES · UNIVERSAL TS
        </div>
        <h1 class="hp-title">Pre-flight security for untrusted file uploads</h1>
        <p class="hp-lead">
          Zero-dependency, universal TypeScript validator that inspects raw bytes before files reach
          image decoders, archive extractors, PDF renderers, or object storage.
        </p>

        <!-- Inline Install Bar -->
        <div class="hp-install">
          <div class="hp-install__tabs" role="tablist" aria-label="Package manager">
            <button
              v-for="item in INSTALL_CMDS"
              :key="item.id"
              type="button"
              role="tab"
              :aria-selected="installId === item.id"
              class="hp-install__tab"
              :class="{ 'is-active': installId === item.id }"
              @click="installId = item.id"
            >
              {{ item.id }}
            </button>
          </div>
          <div class="hp-install__cmd">
            <code><span class="hp-prompt">$</span> {{ activeInstallCmd }}</code>
            <button
              type="button"
              class="hp-copy-btn"
              :aria-label="copied ? 'Copied' : 'Copy install command'"
              @click="copyInstall"
            >
              <svg
                v-if="copied"
                width="13"
                height="13"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2.2"
                stroke-linecap="round"
                stroke-linejoin="round"
                aria-hidden="true"
              >
                <path d="M20 6 9 17l-5-5" />
              </svg>
              <svg
                v-else
                width="13"
                height="13"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2"
                stroke-linecap="round"
                stroke-linejoin="round"
                aria-hidden="true"
              >
                <rect x="9" y="9" width="13" height="13" rx="2" />
                <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
              </svg>
              <span>{{ copied ? "Copied" : "Copy" }}</span>
            </button>
          </div>
        </div>

        <div class="hp-actions">
          <a class="hp-btn hp-btn--primary" :href="withBase('/guide/getting-started')">
            <span>Get Started</span>
            <svg
              width="14"
              height="14"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2.2"
              stroke-linecap="round"
              stroke-linejoin="round"
              aria-hidden="true"
            >
              <path d="M5 12h14" />
              <path d="m13 6 6 6-6 6" />
            </svg>
          </a>
          <a class="hp-btn hp-btn--secondary" :href="withBase('/playground')">
            Live Playground
          </a>
          <a
            class="hp-btn hp-btn--ghost"
            href="https://github.com/szwedzik/blobguard"
            target="_blank"
            rel="noopener noreferrer"
          >
            <svg
              width="15"
              height="15"
              viewBox="0 0 24 24"
              fill="currentColor"
              aria-hidden="true"
            >
              <path
                d="M12 .5a12 12 0 0 0-3.79 23.4c.6.11.82-.26.82-.58v-2.03c-3.34.73-4.04-1.61-4.04-1.61-.55-1.39-1.34-1.76-1.34-1.76-1.09-.74.08-.73.08-.73 1.2.09 1.84 1.24 1.84 1.24 1.07 1.83 2.81 1.3 3.5 1 .1-.78.42-1.3.76-1.6-2.67-.3-5.47-1.34-5.47-5.93 0-1.31.47-2.38 1.24-3.22-.12-.3-.54-1.52.12-3.18 0 0 1.01-.32 3.3 1.23a11.5 11.5 0 0 1 6 0c2.29-1.55 3.3-1.23 3.3-1.23.66 1.66.24 2.88.12 3.18.77.84 1.24 1.91 1.24 3.22 0 4.6-2.81 5.62-5.48 5.92.43.37.81 1.1.81 2.22v3.29c0 .32.22.7.82.58A12 12 0 0 0 12 .5Z"
              />
            </svg>
            <span>GitHub</span>
          </a>
        </div>
      </div>

      <!-- Signature Live Hex + ASCII Byte Inspector -->
      <div class="hp-inspector">
        <div class="hp-inspector__bar">
          <div class="hp-inspector__tabs" role="tablist" aria-label="Sample payloads">
            <button
              v-for="sample in SAMPLES"
              :key="sample.key"
              type="button"
              role="tab"
              :aria-selected="activeKey === sample.key"
              class="hp-file-tab"
              :class="{ 'is-active': activeKey === sample.key }"
              @click="selectSample(sample.key)"
            >
              {{ sample.filename }}
            </button>
          </div>
        </div>

        <div class="hp-hex-wrap">
          <div class="hp-hex-header">
            <span class="hp-hex-addr">OFF</span>
            <span class="hp-hex-bytes">00 01 02 03 04 05 06 07  08 09 0A 0B 0C 0D 0E 0F</span>
            <span class="hp-hex-ascii">ASCII</span>
          </div>
          <div class="hp-hex-body">
            <div v-for="row in hexRows" :key="row.addr" class="hp-hex-row">
              <span class="hp-hex-addr">{{ row.addr }}</span>
              <span class="hp-hex-bytes">
                <template v-for="(cell, i) in row.cells" :key="cell.idx">
                  <span v-if="i === 8" class="hp-hex-gap" aria-hidden="true"></span>
                  <span
                    class="hp-byte"
                    :class="{
                      'is-hl': cell.hl,
                      'is-ok': cell.hl && verdict.ok,
                      'is-bad': cell.hl && !verdict.ok,
                      'is-empty': cell.empty,
                    }"
                  >{{ cell.hex }}</span>
                </template>
              </span>
              <span class="hp-hex-ascii">
                <span
                  v-for="cell in row.cells"
                  :key="cell.idx"
                  class="hp-ch"
                  :class="{
                    'is-hl': cell.hl,
                    'is-ok': cell.hl && verdict.ok,
                    'is-bad': cell.hl && !verdict.ok,
                  }"
                >{{ cell.ch }}</span>
              </span>
            </div>
          </div>
        </div>

        <div class="hp-annotation">
          {{ activeSample.annotation }}
        </div>

        <div class="hp-verdict" :class="verdict.ok ? 'is-ok' : 'is-bad'">
          <div class="hp-verdict__top">
            <div class="hp-verdict__status">
              <span class="hp-dot" aria-hidden="true"></span>
              <span class="hp-verdict__label">{{ verdict.ok ? "ACCEPTED" : "BLOCKED" }}</span>
              <strong class="hp-verdict__code">
                {{ verdict.ok ? verdict.detectedMime : verdict.code }}
              </strong>
            </div>
            <div class="hp-verdict__meta">
              <span>{{ activeSample.bytes.length }} B</span>
              <span v-if="elapsedLabel">· {{ elapsedLabel }}</span>
            </div>
          </div>
          <div class="hp-verdict__msg">
            {{
              verdict.ok
                ? `extension=.${verdict.extension} · ${verdict.meta.width}×${verdict.meta.height} (${verdict.meta.pixels} px)`
                : verdict.message
            }}
          </div>
        </div>
      </div>
    </section>

    <!-- Shiki Code Example + Original v1 Features Band -->
    <section class="hp-band hp-split">
      <div class="hp-doc-slot vp-doc">
        <div class="hp-section-kicker hp-slot-kicker">QUICK EXAMPLE</div>
        <slot name="code" />
      </div>

      <div class="hp-invariants">
        <div class="hp-section-kicker">WHY BLOBGUARD</div>
        <div v-for="feat in FEATURES" :key="feat.num" class="hp-inv">
          <span class="hp-inv__num">{{ feat.num }}</span>
          <div>
            <div class="hp-inv__title">{{ feat.title }}</div>
            <div class="hp-inv__desc">{{ feat.desc }}</div>
          </div>
        </div>
      </div>
    </section>

    <!-- Supported Formats Matrix -->
    <section class="hp-band">
      <div class="hp-band-head">
        <div>
          <div class="hp-section-kicker">SUPPORTED FORMATS</div>
          <h2 class="hp-h2">Seven hand-written parsers. Zero decompression.</h2>
        </div>
        <a class="hp-link-inline" :href="withBase('/guide/formats')">
          <span>Full format specs</span>
          <svg
            width="13"
            height="13"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
            stroke-linejoin="round"
            aria-hidden="true"
          >
            <path d="M5 12h14" />
            <path d="m13 6 6 6-6 6" />
          </svg>
        </a>
      </div>
      <div class="hp-table-wrap">
        <table class="hp-table">
          <thead>
            <tr>
              <th>Format</th>
              <th>Signature</th>
              <th>Threats Blocked</th>
              <th>Policy</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="fmt in FORMATS" :key="fmt.name">
              <td class="hp-td-name">{{ fmt.name }}</td>
              <td class="hp-td-mono">{{ fmt.sig }}</td>
              <td>{{ fmt.threats }}</td>
              <td class="hp-td-mono">{{ fmt.policy }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- AI Agent Setup Band -->
    <section class="hp-band hp-agent">
      <div class="hp-agent__copy">
        <div class="hp-section-kicker">FOR CODING AGENTS</div>
        <h2 class="hp-h2">Set it up with one prompt.</h2>
        <p class="hp-agent__desc">
          Using Claude Code, Cursor, Codex, Copilot, or Antigravity? Paste this prompt into your
          repo — these docs ship machine-readable Markdown endpoints for agents.
        </p>
        <div class="hp-agent__links">
          <a
            href="https://szwedzik.github.io/blobguard/llms.txt"
            target="_blank"
            rel="noopener noreferrer"
          >
            <span>llms.txt</span>
            <svg
              width="12"
              height="12"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              stroke-linecap="round"
              stroke-linejoin="round"
              aria-hidden="true"
            >
              <path d="M7 17 17 7" />
              <path d="M9 7h8v8" />
            </svg>
          </a>
          <a
            href="https://szwedzik.github.io/blobguard/llms-full.txt"
            target="_blank"
            rel="noopener noreferrer"
          >
            <span>llms-full.txt</span>
            <svg
              width="12"
              height="12"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              stroke-linecap="round"
              stroke-linejoin="round"
              aria-hidden="true"
            >
              <path d="M7 17 17 7" />
              <path d="M9 7h8v8" />
            </svg>
          </a>
        </div>
      </div>
      <div class="hp-doc-slot vp-doc">
        <slot name="prompt" />
      </div>
    </section>

    <!-- Closing ruled links strip -->
    <nav class="hp-links-strip" aria-label="Documentation links">
      <a :href="withBase('/playground')">Live Playground</a>
      <a :href="withBase('/reference/api')">API &amp; Types</a>
      <a :href="withBase('/reference/policy')">Policy Options</a>
      <a :href="withBase('/reference/rejection-codes')">Rejection Codes</a>
      <a :href="withBase('/guide/security-model')">Security Model</a>
      <a
        href="https://www.bestpractices.dev/projects/18469"
        target="_blank"
        rel="noopener noreferrer"
      >
        OpenSSF Best Practices
      </a>
      <a href="https://www.npmjs.com/package/blobguard" target="_blank" rel="noopener noreferrer">
        npm
      </a>
    </nav>

    <footer class="hp-footer">
      <span>Released under the MIT License.</span>
      <span>Copyright © 2026 Paweł Łukasiewicz</span>
    </footer>
  </div>
</template>

<style scoped>
.hp {
  max-width: 1220px;
  margin: 0 auto;
  padding: 52px 24px 64px;
  color: var(--bg-ink);
}

/* Shared typography */
.hp-eyebrow,
.hp-section-kicker {
  font-family: var(--vp-font-family-mono);
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--bg-subtle);
}

.hp-eyebrow__ver {
  text-transform: none;
  color: var(--bg-ink);
  text-decoration: none;
  border-bottom: 1px solid var(--bg-border-strong);
  padding-bottom: 1px;
  transition: border-color 0.15s ease;
}

.hp-eyebrow__ver:hover {
  border-bottom-color: var(--bg-ink);
}

.hp-slot-kicker {
  margin-bottom: 10px;
}

.hp-h2 {
  margin: 6px 0 0;
  font-size: 24px;
  font-weight: 650;
  letter-spacing: -0.025em;
  line-height: 1.2;
  color: var(--bg-ink);
}

.hp-band {
  margin-top: 64px;
  padding-top: 44px;
  border-top: 1px solid var(--bg-border);
}

/* Split Hero */
.hp-hero {
  display: grid;
  grid-template-columns: minmax(0, 0.95fr) minmax(0, 1.15fr);
  gap: 44px;
  align-items: start;
}

.hp-title {
  margin: 14px 0 0;
  font-size: clamp(32px, 4.1vw, 46px);
  font-weight: 700;
  line-height: 1.08;
  letter-spacing: -0.035em;
  color: var(--bg-ink);
}

.hp-lead {
  margin: 18px 0 0;
  font-size: 16px;
  line-height: 1.6;
  color: var(--bg-muted);
  max-width: 48ch;
}

/* Inline install bar */
.hp-install {
  margin-top: 26px;
  border: 1px solid var(--bg-border-strong);
  border-radius: 8px;
  overflow: hidden;
  background-color: var(--bg-panel);
  max-width: 440px;
}

.hp-install__tabs {
  display: flex;
  border-bottom: 1px solid var(--bg-border);
  background-color: var(--bg-panel-elev);
}

.hp-install__tab {
  padding: 6px 12px;
  font-family: var(--vp-font-family-mono);
  font-size: 11.5px;
  color: var(--bg-subtle);
  background: transparent;
  border: none;
  border-right: 1px solid var(--bg-border);
  cursor: pointer;
}

.hp-install__tab:hover {
  color: var(--bg-ink);
}

.hp-install__tab.is-active {
  color: var(--bg-ink);
  background-color: var(--bg-panel);
  font-weight: 600;
}

.hp-install__cmd {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 12px;
  font-family: var(--vp-font-family-mono);
  font-size: 13px;
}

.hp-prompt {
  color: var(--bg-subtle);
  user-select: none;
  margin-right: 4px;
}

.hp-copy-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 4px 10px;
  border: 1px solid var(--bg-border-strong);
  border-radius: 6px;
  background-color: var(--bg-surface);
  color: var(--bg-muted);
  font-family: var(--vp-font-family-base);
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  white-space: nowrap;
  transition: color 0.15s, border-color 0.15s, background-color 0.15s;
}

.hp-copy-btn:hover {
  color: var(--bg-ink);
  border-color: var(--bg-ink);
}

/* Buttons */
.hp-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  margin-top: 22px;
}

.hp-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 7px;
  height: 40px;
  padding: 0 18px;
  border-radius: 8px;
  font-size: 14px;
  font-weight: 600;
  line-height: 1;
  text-decoration: none;
  white-space: nowrap;
  transition: background-color 0.15s, border-color 0.15s, color 0.15s;
}

.hp-btn--primary {
  background-color: #4f46e5;
  color: #ffffff;
  border: 1px solid #4f46e5;
}

.hp-btn--primary:hover {
  background-color: #4338ca;
  border-color: #4338ca;
}

.dark .hp-btn--primary {
  background-color: #6366f1;
  border-color: #6366f1;
  color: #ffffff;
}

.dark .hp-btn--primary:hover {
  background-color: #4f46e5;
  border-color: #4f46e5;
}

.hp-btn--secondary {
  background-color: var(--bg-panel-elev);
  color: var(--bg-ink);
  border: 1px solid var(--bg-border-strong);
}

.hp-btn--secondary:hover {
  border-color: var(--bg-ink);
  background-color: var(--bg-panel);
}

.hp-btn--ghost {
  background-color: transparent;
  color: var(--bg-muted);
  border: 1px solid transparent;
  padding: 0 12px;
}

.hp-btn--ghost:hover {
  color: var(--bg-ink);
  background-color: var(--bg-panel);
  border-color: var(--bg-border);
}

.hp-link-inline {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 13.5px;
  font-weight: 500;
  color: var(--bg-muted);
  text-decoration: none;
  white-space: nowrap;
}

.hp-link-inline:hover {
  color: var(--bg-ink);
}

/* Signature Live Hex Inspector */
.hp-inspector {
  border: 1px solid var(--bg-border-strong);
  border-radius: 8px;
  overflow: hidden;
  background-color: var(--bg-panel);
}

.hp-inspector__bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-bottom: 1px solid var(--bg-border);
  background-color: var(--bg-panel-elev);
  overflow-x: auto;
}

.hp-inspector__tabs {
  display: flex;
  min-width: max-content;
}

.hp-file-tab {
  padding: 9px 13px;
  border: none;
  border-right: 1px solid var(--bg-border);
  background: transparent;
  font-family: var(--vp-font-family-mono);
  font-size: 11.5px;
  color: var(--bg-subtle);
  cursor: pointer;
  white-space: nowrap;
}

.hp-file-tab:hover {
  color: var(--bg-ink);
}

.hp-file-tab.is-active {
  background-color: var(--bg-panel);
  color: var(--bg-ink);
  font-weight: 600;
  box-shadow: inset 0 -2px 0 var(--vp-c-brand-1);
}

.hp-hex-wrap {
  padding: 14px 16px;
  overflow-x: auto;
  font-family: var(--vp-font-family-mono);
  font-size: 12px;
  line-height: 1.85;
}

.hp-hex-header,
.hp-hex-row {
  display: grid;
  grid-template-columns: 38px max-content max-content;
  gap: 16px;
  align-items: center;
  white-space: pre;
}

.hp-hex-header {
  font-size: 10.5px;
  color: var(--bg-subtle);
  padding-bottom: 6px;
  margin-bottom: 4px;
  border-bottom: 1px solid var(--bg-border);
}

.hp-hex-addr {
  color: var(--bg-subtle);
  font-variant-numeric: tabular-nums;
}

.hp-hex-bytes {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.hp-hex-gap {
  display: inline-block;
  width: 6px;
}

.hp-byte {
  display: inline-block;
  min-width: 18px;
  text-align: center;
  border-radius: 3px;
  padding: 0 1px;
  color: var(--bg-muted);
}

.hp-byte.is-hl.is-bad {
  background-color: var(--bg-danger-bg);
  color: var(--bg-danger-fg);
  box-shadow: inset 0 0 0 1px var(--bg-danger-ring);
  font-weight: 600;
}

.hp-byte.is-hl.is-ok {
  background-color: var(--bg-ok-bg);
  color: var(--bg-ok-fg);
  box-shadow: inset 0 0 0 1px var(--bg-ok-ring);
  font-weight: 600;
}

.hp-hex-ascii {
  display: inline-flex;
  color: var(--bg-muted);
  border-left: 1px solid var(--bg-border);
  padding-left: 12px;
}

.hp-ch {
  display: inline-block;
  width: 0.62em;
  text-align: center;
}

.hp-ch.is-hl.is-bad {
  background-color: var(--bg-danger-bg);
  color: var(--bg-danger-fg);
  font-weight: 600;
}

.hp-ch.is-hl.is-ok {
  background-color: var(--bg-ok-bg);
  color: var(--bg-ok-fg);
  font-weight: 600;
}

.hp-annotation {
  padding: 7px 16px;
  border-top: 1px solid var(--bg-border);
  font-family: var(--vp-font-family-mono);
  font-size: 11px;
  color: var(--bg-subtle);
  background-color: var(--bg-panel-elev);
}

.hp-verdict {
  padding: 12px 16px;
  border-top: 1px solid var(--bg-border);
  font-family: var(--vp-font-family-mono);
}

.hp-verdict.is-bad {
  background-color: var(--bg-danger-bg);
}

.hp-verdict.is-ok {
  background-color: var(--bg-ok-bg);
}

.hp-verdict__top {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.hp-verdict__status {
  display: flex;
  align-items: center;
  gap: 8px;
}

.hp-dot {
  width: 7px;
  height: 7px;
  border-radius: 999px;
}

.hp-verdict.is-bad .hp-dot {
  background-color: var(--bg-danger-fg);
}

.hp-verdict.is-ok .hp-dot {
  background-color: var(--bg-ok-fg);
}

.hp-verdict__label {
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.06em;
}

.hp-verdict.is-bad .hp-verdict__label {
  color: var(--bg-danger-fg);
}

.hp-verdict.is-ok .hp-verdict__label {
  color: var(--bg-ok-fg);
}

.hp-verdict__code {
  font-size: 13px;
  color: var(--bg-ink);
}

.hp-verdict__meta {
  display: flex;
  gap: 6px;
  font-size: 11.5px;
  color: var(--bg-muted);
  font-variant-numeric: tabular-nums;
}

.hp-verdict__msg {
  margin-top: 4px;
  font-size: 12px;
  color: var(--bg-muted);
  line-height: 1.45;
}

/* Shiki slot normalization */
.hp-doc-slot {
  min-width: 0;
}

.hp-doc-slot :deep(.vp-code-group) {
  margin-top: 0 !important;
}

.hp-doc-slot :deep(div[class*="language-"]) {
  margin: 0 !important;
  border-radius: 8px;
  border: 1px solid var(--bg-border-strong);
}

.hp-doc-slot :deep(.vp-code-group div[class*="language-"]) {
  border-top-left-radius: 0;
  border-top-right-radius: 0;
  border-top: none;
}

.hp-doc-slot :deep(.vp-code-group .tabs) {
  margin: 0 !important;
  border: 1px solid var(--bg-border-strong);
  border-bottom: 1px solid var(--bg-border);
  border-top-left-radius: 8px;
  border-top-right-radius: 8px;
}

.hp-doc-slot :deep(div[class*="language-"] pre code) {
  font-size: 13px;
  line-height: 1.65;
}

.hp-doc-slot :deep(div.language-text pre code) {
  white-space: pre-wrap;
  word-break: break-word;
}

/* Code + v1 Features Band */
.hp-split {
  display: grid;
  grid-template-columns: minmax(0, 1.38fr) minmax(0, 0.82fr);
  gap: 36px;
  align-items: start;
}

.hp-invariants {
  display: flex;
  flex-direction: column;
}

.hp-invariants .hp-section-kicker {
  margin-bottom: 10px;
}

.hp-inv {
  display: grid;
  grid-template-columns: 28px 1fr;
  gap: 12px;
  padding: 11px 0;
  border-top: 1px solid var(--bg-border);
}

.hp-inv__num {
  font-family: var(--vp-font-family-mono);
  font-size: 11.5px;
  color: var(--bg-subtle);
  padding-top: 2px;
}

.hp-inv__title {
  font-size: 14px;
  font-weight: 600;
  color: var(--bg-ink);
}

.hp-inv__desc {
  margin-top: 2px;
  font-size: 13px;
  line-height: 1.5;
  color: var(--bg-muted);
}

/* Formats table */
.hp-band-head {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 20px;
}

.hp-table-wrap {
  overflow-x: auto;
  border-top: 1px solid var(--bg-border-strong);
  border-bottom: 1px solid var(--bg-border-strong);
}

.hp-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13.5px;
  text-align: left;
}

.hp-table th {
  padding: 10px 14px 10px 0;
  font-family: var(--vp-font-family-mono);
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--bg-subtle);
  border-bottom: 1px solid var(--bg-border);
}

.hp-table td {
  padding: 12px 14px 12px 0;
  border-bottom: 1px solid var(--bg-border);
  color: var(--bg-muted);
  vertical-align: top;
}

.hp-table tr:last-child td {
  border-bottom: none;
}

.hp-td-name {
  font-weight: 600;
  color: var(--bg-ink) !important;
  white-space: nowrap;
}

.hp-td-mono {
  font-family: var(--vp-font-family-mono);
  font-size: 12px;
  white-space: nowrap;
  color: var(--bg-ink) !important;
}

/* AI Agent band */
.hp-agent {
  display: grid;
  grid-template-columns: minmax(0, 0.72fr) minmax(0, 1.28fr);
  gap: 40px;
  align-items: start;
}

.hp-agent__desc {
  margin: 12px 0 0;
  font-size: 14px;
  line-height: 1.6;
  color: var(--bg-muted);
}

.hp-agent__links {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  margin-top: 16px;
  font-family: var(--vp-font-family-mono);
  font-size: 12.5px;
}

.hp-agent__links a {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  color: var(--bg-ink);
  text-decoration: none;
  border-bottom: 1px solid var(--bg-border-strong);
  padding-bottom: 2px;
}

.hp-agent__links a:hover {
  border-bottom-color: var(--bg-ink);
}

/* Closing strip */
.hp-links-strip {
  display: flex;
  flex-wrap: wrap;
  gap: 14px 28px;
  margin-top: 56px;
  padding-top: 24px;
  border-top: 1px solid var(--bg-border);
  font-size: 13px;
  font-weight: 500;
}

.hp-links-strip a {
  color: var(--bg-muted);
  text-decoration: none;
}

.hp-links-strip a:hover {
  color: var(--bg-ink);
}

.hp-footer {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 8px 24px;
  margin-top: 24px;
  padding-top: 16px;
  border-top: 1px solid var(--bg-border);
  font-size: 12.5px;
  color: var(--bg-subtle);
}

/* Responsive */
@media (max-width: 1180px) {
  .hp-hero,
  .hp-split,
  .hp-agent {
    grid-template-columns: 1fr;
    gap: 32px;
  }

  .hp {
    padding: 36px 20px 56px;
  }
}

@media (max-width: 520px) {
  .hp-hex-wrap {
    font-size: 10.5px;
    padding: 12px;
  }

  .hp-hex-header,
  .hp-hex-row {
    grid-template-columns: 30px max-content max-content;
    gap: 10px;
  }

  .hp-byte {
    min-width: 15px;
  }

  .hp-hex-bytes {
    gap: 2px;
  }
}
</style>
