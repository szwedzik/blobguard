<script setup>
import { onMounted, reactive, ref, watch } from "vue";
import { createGuard } from "../../../dist/index.js";

const ALL_MIMES = [
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/gif",
  "application/zip",
  "image/svg+xml",
  "application/pdf",
];

const encoder = new TextEncoder();

function concat(...parts) {
  const chunks = parts.map((p) =>
    typeof p === "string"
      ? encoder.encode(p)
      : p instanceof Uint8Array
        ? p
        : Uint8Array.from(p),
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
  const idat = [0x78, 0x01, 0x01, 0x04, 0x00, 0xfb, 0xff, 0x00, 0xff, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00];
  return concat(sig, pngChunk("IHDR", ihdr), pngChunk("IDAT", idat), pngChunk("IEND"));
}

function makeZipSingle(entryName, dataBytes) {
  const name = encoder.encode(entryName);
  const crc = crc32(dataBytes);
  const local = concat(
    u32le(0x04034b50), u16le(20), u16le(0), u16le(0), u16le(0), u16le(0x21),
    u32le(crc), u32le(dataBytes.length), u32le(dataBytes.length),
    u16le(name.length), u16le(0), name, dataBytes,
  );
  const central = concat(
    u32le(0x02014b50), u16le(20), u16le(20), u16le(0), u16le(0), u16le(0), u16le(0x21),
    u32le(crc), u32le(dataBytes.length), u32le(dataBytes.length),
    u16le(name.length), u16le(0), u16le(0), u16le(0), u16le(0), u32le(0), u32le(0), name,
  );
  const eocd = concat(
    u32le(0x06054b50), u16le(0), u16le(0), u16le(1), u16le(1),
    u32le(central.length), u32le(local.length), u16le(0),
  );
  return concat(local, central, eocd);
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

const SAMPLE_DEFS = [
  {
    key: "png-valid",
    title: "Valid 16×16 PNG",
    subtitle: "Clean raster image",
    filename: "sample.png",
    declaredMime: "image/png",
    build: () => makePng(16, 16),
  },
  {
    key: "png-flood",
    title: "65535×65535 PNG flood",
    subtitle: "Decompression bomb",
    filename: "flood.png",
    declaredMime: "image/png",
    build: () => makePng(65535, 65535),
  },
  {
    key: "zip-slip",
    title: "Zip Slip ../../.env",
    subtitle: "Path traversal entry",
    filename: "bundle.zip",
    declaredMime: "application/zip",
    build: () => makeZipSingle("../../.env", encoder.encode("SECRET=1")),
  },
  {
    key: "svg-xss",
    title: "SVG entity XSS",
    subtitle: "&#x6a;avascript: URI",
    filename: "icon.svg",
    declaredMime: "image/svg+xml",
    build: () =>
      encoder.encode(
        '<svg xmlns="http://www.w3.org/2000/svg"><a href="&#x6a;avascript:alert(1)"><rect width="10" height="10"/></a></svg>',
      ),
  },
  {
    key: "pdf-js",
    title: "PDF /J#61vaScript",
    subtitle: "Hex-escaped action token",
    filename: "invoice.pdf",
    declaredMime: "application/pdf",
    build: () => makePdf("/J#61vaScript << >>"),
  },
  {
    key: "double-ext",
    title: "Double ext .php.jpg",
    subtitle: "Handler confusion",
    filename: "shell.php.jpg",
    declaredMime: "image/png",
    build: () => makePng(16, 16),
  },
];

const activeKey = ref("png-valid");
const uploadedFile = ref(null);
const isDragover = ref(false);
const copied = ref(false);
const verdict = ref(null);
const elapsedMs = ref(0);
const sourceLabel = ref("sample.png");
const errorMsg = ref("");

const policy = reactive({
  rejectTrailingData: false,
  strictMimeMatch: true,
  strictExtensionMatch: true,
  blockPathTraversal: true,
  svgRejectActiveContent: true,
  pdfRejectActiveContent: true,
});

async function runInspection() {
  errorMsg.value = "";
  try {
    const guard = createGuard({
      maxBytes: 25 * 1024 * 1024,
      allow: ALL_MIMES,
      strictMimeMatch: policy.strictMimeMatch,
      strictExtensionMatch: policy.strictExtensionMatch,
      image: { rejectTrailingData: policy.rejectTrailingData },
      zip: { blockPathTraversal: policy.blockPathTraversal },
      svg: { rejectActiveContent: policy.svgRejectActiveContent },
      pdf: { rejectActiveContent: policy.pdfRejectActiveContent },
    });

    if (uploadedFile.value) {
      const f = uploadedFile.value;
      const t0 = performance.now();
      const res = await guard.inspectBlob(f);
      elapsedMs.value = performance.now() - t0;
      sourceLabel.value = f.name || "uploaded file";
      verdict.value = res;
      return;
    }

    const sample = SAMPLE_DEFS.find((s) => s.key === activeKey.value) ?? SAMPLE_DEFS[0];
    const bytes = sample.build();
    const t0 = performance.now();
    const res = guard.inspect(bytes, {
      filename: sample.filename,
      declaredMime: sample.declaredMime,
    });
    elapsedMs.value = performance.now() - t0;
    sourceLabel.value = sample.filename;
    verdict.value = res;
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err);
  }
}

function selectSample(key) {
  uploadedFile.value = null;
  activeKey.value = key;
  void runInspection();
}

function onFileChange(event) {
  const file = event.target?.files?.[0];
  if (!file) return;
  uploadedFile.value = file;
  activeKey.value = "";
  void runInspection();
}

function onDrop(event) {
  isDragover.value = false;
  const file = event.dataTransfer?.files?.[0];
  if (!file) return;
  uploadedFile.value = file;
  activeKey.value = "";
  void runInspection();
}

async function copyJson() {
  if (!verdict.value) return;
  try {
    await navigator.clipboard.writeText(JSON.stringify(verdict.value, null, 2));
    copied.value = true;
    setTimeout(() => {
      copied.value = false;
    }, 1200);
  } catch {
    copied.value = false;
  }
}

watch(policy, () => void runInspection(), { deep: true });
onMounted(() => void runInspection());
</script>

<template>
  <div class="bg-pg">
    <label
      class="bg-dropzone"
      :class="{ 'is-dragover': isDragover }"
      @dragenter.prevent="isDragover = true"
      @dragover.prevent="isDragover = true"
      @dragleave.prevent="isDragover = false"
      @drop.prevent="onDrop"
    >
      <div class="bg-dropzone__copy">
        <strong>Drop any file here or click to browse</strong>
        <span>100% client-side — runs locally in your browser via <code>inspectBlob()</code>.</span>
      </div>
      <span class="bg-dropzone__cta">Choose file</span>
      <input type="file" @change="onFileChange" />
    </label>

    <div class="bg-section">
      <div class="bg-label">Synthetic byte fixtures</div>
      <div class="bg-samples">
        <button
          v-for="sample in SAMPLE_DEFS"
          :key="sample.key"
          type="button"
          class="bg-sample"
          :class="{ 'is-active': !uploadedFile && activeKey === sample.key }"
          @click="selectSample(sample.key)"
        >
          <span class="bg-sample__title">{{ sample.title }}</span>
          <span class="bg-sample__sub">{{ sample.subtitle }}</span>
        </button>
      </div>
    </div>

    <div class="bg-section">
      <div class="bg-label">Policy toggles</div>
      <div class="bg-toggles">
        <label class="bg-toggle">
          <input type="checkbox" v-model="policy.strictMimeMatch" />
          <code>strictMimeMatch</code>
        </label>
        <label class="bg-toggle">
          <input type="checkbox" v-model="policy.strictExtensionMatch" />
          <code>strictExtensionMatch</code>
        </label>
        <label class="bg-toggle">
          <input type="checkbox" v-model="policy.rejectTrailingData" />
          <code>image.rejectTrailingData</code>
        </label>
        <label class="bg-toggle">
          <input type="checkbox" v-model="policy.blockPathTraversal" />
          <code>zip.blockPathTraversal</code>
        </label>
        <label class="bg-toggle">
          <input type="checkbox" v-model="policy.svgRejectActiveContent" />
          <code>svg.rejectActiveContent</code>
        </label>
        <label class="bg-toggle">
          <input type="checkbox" v-model="policy.pdfRejectActiveContent" />
          <code>pdf.rejectActiveContent</code>
        </label>
      </div>
    </div>

    <div v-if="errorMsg" class="bg-error">{{ errorMsg }}</div>

    <div v-if="verdict" class="bg-verdict">
      <div class="bg-verdict__bar" :class="verdict.ok ? 'is-ok' : 'is-fail'">
        <div class="bg-verdict__status">
          <span class="bg-pill">{{ verdict.ok ? "ACCEPTED" : "BLOCKED" }}</span>
          <strong>{{ verdict.ok ? verdict.detectedMime : verdict.code }}</strong>
          <span class="bg-verdict__source">{{ sourceLabel }}</span>
        </div>
        <div class="bg-verdict__actions">
          <span class="bg-timing">{{ elapsedMs.toFixed(2) }} ms</span>
          <button type="button" class="bg-copy" @click="copyJson">
            {{ copied ? "Copied" : "Copy JSON" }}
          </button>
        </div>
      </div>
      <pre class="bg-json"><code>{{ JSON.stringify(verdict, null, 2) }}</code></pre>
    </div>
  </div>
</template>

<style scoped>
.bg-pg {
  display: flex;
  flex-direction: column;
  gap: 20px;
  margin-top: 20px;
}

.bg-dropzone {
  position: relative;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 20px 24px;
  border: 1.5px dashed var(--vp-c-divider);
  border-radius: 12px;
  background-color: var(--vp-c-bg-soft);
  cursor: pointer;
  transition: border-color 0.2s, background-color 0.2s;
}

.bg-dropzone:hover,
.bg-dropzone.is-dragover {
  border-color: var(--vp-c-brand-1);
  background-color: var(--vp-c-brand-soft);
}

.bg-dropzone input[type="file"] {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  opacity: 0;
  cursor: pointer;
}

.bg-dropzone__copy {
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: 14px;
  color: var(--vp-c-text-2);
}

.bg-dropzone__copy strong {
  color: var(--vp-c-text-1);
  font-size: 15px;
}

.bg-dropzone__cta {
  flex-shrink: 0;
  padding: 8px 14px;
  border-radius: 8px;
  background-color: var(--vp-c-brand-1);
  color: var(--vp-c-white);
  font-size: 13px;
  font-weight: 600;
}

.bg-section {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.bg-label {
  font-size: 13px;
  font-weight: 600;
  color: var(--vp-c-text-2);
}

.bg-samples {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
  gap: 10px;
}

.bg-sample {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 2px;
  padding: 10px 14px;
  border: 1px solid var(--vp-c-divider);
  border-radius: 10px;
  background-color: var(--vp-c-bg-soft);
  text-align: left;
  cursor: pointer;
  transition: border-color 0.15s, background-color 0.15s;
}

.bg-sample:hover {
  border-color: var(--vp-c-brand-1);
}

.bg-sample.is-active {
  border-color: var(--vp-c-brand-1);
  background-color: var(--vp-c-brand-soft);
}

.bg-sample__title {
  font-size: 13px;
  font-weight: 600;
  color: var(--vp-c-text-1);
}

.bg-sample__sub {
  font-size: 12px;
  color: var(--vp-c-text-2);
}

.bg-toggles {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(215px, 1fr));
  gap: 8px 16px;
  padding: 14px 16px;
  border: 1px solid var(--vp-c-divider);
  border-radius: 10px;
  background-color: var(--vp-c-bg-soft);
}

.bg-toggle {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
  cursor: pointer;
  color: var(--vp-c-text-1);
}

.bg-toggle input[type="checkbox"] {
  accent-color: var(--vp-c-brand-1);
  width: 15px;
  height: 15px;
  margin: 0;
  cursor: pointer;
}

.bg-verdict {
  overflow: hidden;
  border: 1px solid var(--vp-c-divider);
  border-radius: 12px;
  background-color: var(--vp-code-block-bg);
}

.bg-verdict__bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 16px;
  border-bottom: 1px solid var(--vp-c-divider);
}

.bg-verdict__bar.is-ok {
  background-color: var(--vp-c-green-soft);
}

.bg-verdict__bar.is-fail {
  background-color: var(--vp-c-danger-soft);
}

.bg-verdict__status {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  font-size: 14px;
  color: var(--vp-c-text-1);
}

.bg-pill {
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.04em;
  background-color: var(--vp-c-bg);
  color: var(--vp-c-text-1);
  border: 1px solid var(--vp-c-divider);
}

.bg-verdict__source {
  font-family: var(--vp-font-family-mono);
  font-size: 12px;
  color: var(--vp-c-text-2);
}

.bg-verdict__actions {
  display: flex;
  align-items: center;
  gap: 10px;
}

.bg-timing {
  font-family: var(--vp-font-family-mono);
  font-variant-numeric: tabular-nums;
  font-size: 12px;
  color: var(--vp-c-text-2);
}

.bg-copy {
  padding: 4px 10px;
  border: 1px solid var(--vp-c-divider);
  border-radius: 6px;
  background-color: var(--vp-c-bg);
  color: var(--vp-c-text-1);
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
}

.bg-copy:hover {
  border-color: var(--vp-c-brand-1);
}

.bg-json {
  margin: 0;
  padding: 16px;
  overflow-x: auto;
  font-family: var(--vp-font-family-mono);
  font-size: 13px;
  line-height: 1.55;
  color: var(--vp-c-text-1);
}

.bg-error {
  padding: 12px 16px;
  border-radius: 8px;
  background-color: var(--vp-c-danger-soft);
  color: var(--vp-c-text-1);
  font-size: 14px;
}

@media (max-width: 640px) {
  .bg-dropzone {
    flex-direction: column;
    align-items: flex-start;
  }
}
</style>
