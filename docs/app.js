// Zero-dependency browser playground & interactive controls for blobguard docs.

const ALL_MIMES = [
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/gif",
  "application/zip",
  "image/svg+xml",
  "application/pdf",
];

// ---------------------------------------------------------------------------
// Minimal synthetic byte fixture builders (mirrors test/fixtures.ts)
// ---------------------------------------------------------------------------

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
const u32be = (n) => [
  (n >>> 24) & 0xff,
  (n >>> 16) & 0xff,
  (n >>> 8) & 0xff,
  n & 0xff,
];
const u32le = (n) => [
  n & 0xff,
  (n >>> 8) & 0xff,
  (n >>> 16) & 0xff,
  (n >>> 24) & 0xff,
];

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

export function buildSamples() {
  return {
    "png-valid": {
      label: "valid.png",
      bytes: makePng(16, 16),
      context: { filename: "sample.png", declaredMime: "image/png" },
    },
    "png-flood": {
      label: "flood.png",
      bytes: makePng(65535, 65535),
      context: { filename: "flood.png", declaredMime: "image/png" },
    },
    "zip-slip": {
      label: "slip.zip",
      bytes: makeZipSingle("../../.env", encoder.encode("SECRET=1")),
      context: { filename: "bundle.zip", declaredMime: "application/zip" },
    },
    "svg-xss": {
      label: "xss.svg",
      bytes: encoder.encode(
        '<svg xmlns="http://www.w3.org/2000/svg"><a href="&#x6a;avascript:alert(1)"><rect width="10" height="10"/></a></svg>',
      ),
      context: { filename: "icon.svg", declaredMime: "image/svg+xml" },
    },
    "pdf-js": {
      label: "active.pdf",
      bytes: makePdf("/J#61vaScript << >>"),
      context: { filename: "invoice.pdf", declaredMime: "application/pdf" },
    },
    "double-ext": {
      label: "shell.php.jpg",
      bytes: makePng(16, 16),
      context: { filename: "shell.php.jpg", declaredMime: "image/png" },
    },
  };
}

// ---------------------------------------------------------------------------
// Load blobguard bundle (GitHub Pages ./vendor/blobguard.js or local ../dist/index.js)
// ---------------------------------------------------------------------------

async function loadBlobguard() {
  try {
    return await import("./vendor/blobguard.js");
  } catch {
    return await import("../dist/index.js");
  }
}

// ---------------------------------------------------------------------------
// Browser UI wiring
// ---------------------------------------------------------------------------

function initBrowserUi() {
  const samples = buildSamples();
  const verdictSummary = document.getElementById("verdict-summary");
  const verdictStatus = document.getElementById("verdict-status");
  const verdictTiming = document.getElementById("verdict-timing");
  const verdictJson = document.getElementById("verdict-json");
  const errorBox = document.getElementById("inspector-error");
  const optTrailing = document.getElementById("opt-trailing");
  const optMime = document.getElementById("opt-mime");
  const optExt = document.getElementById("opt-ext");
  const dropzone = document.getElementById("dropzone");
  const fileInput = document.getElementById("file-input");
  const sampleBtns = [...document.querySelectorAll(".sample-btn[data-sample]")];

  let createGuard;
  let activeSampleKey = "png-valid";
  let uploadedFile = null;

  function makeCurrentGuard() {
    return createGuard({
      maxBytes: 25 * 1024 * 1024,
      allow: ALL_MIMES,
      strictMimeMatch: optMime.checked,
      strictExtensionMatch: optExt.checked,
      image: {
        rejectTrailingData: optTrailing.checked,
      },
    });
  }

  function renderVerdict(verdict, elapsedMs, sourceLabel) {
    verdictSummary.classList.toggle("is-ok", verdict.ok);
    verdictSummary.classList.toggle("is-fail", !verdict.ok);
    verdictStatus.textContent = verdict.ok
      ? `Accepted: ${verdict.detectedMime} (${sourceLabel})`
      : `Blocked: ${verdict.code} (${sourceLabel})`;
    verdictTiming.textContent = `${elapsedMs.toFixed(2)} ms`;
    verdictJson.textContent = JSON.stringify(verdict, null, 2);
    errorBox.hidden = true;
  }

  async function runInspection() {
    if (!createGuard) return;
    const guard = makeCurrentGuard();
    try {
      if (uploadedFile) {
        const t0 = performance.now();
        const verdict = await guard.inspectBlob(uploadedFile);
        const elapsed = performance.now() - t0;
        renderVerdict(verdict, elapsed, uploadedFile.name || "uploaded file");
        return;
      }
      const sample = samples[activeSampleKey];
      if (!sample) return;
      const t0 = performance.now();
      const verdict = guard.inspect(sample.bytes, sample.context);
      const elapsed = performance.now() - t0;
      renderVerdict(verdict, elapsed, sample.label);
    } catch (err) {
      errorBox.hidden = false;
      errorBox.textContent = err instanceof Error ? err.message : String(err);
    }
  }

  for (const btn of sampleBtns) {
    btn.addEventListener("click", () => {
      uploadedFile = null;
      activeSampleKey = btn.dataset.sample;
      for (const other of sampleBtns) {
        other.setAttribute("aria-pressed", String(other === btn));
      }
      void runInspection();
    });
  }

  for (const toggle of [optTrailing, optMime, optExt]) {
    toggle.addEventListener("change", () => void runInspection());
  }

  fileInput.addEventListener("change", () => {
    const file = fileInput.files?.[0];
    if (!file) return;
    uploadedFile = file;
    for (const btn of sampleBtns) btn.setAttribute("aria-pressed", "false");
    void runInspection();
  });

  for (const ev of ["dragenter", "dragover"]) {
    dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      dropzone.classList.add("is-dragover");
    });
  }
  for (const ev of ["dragleave", "drop"]) {
    dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      dropzone.classList.remove("is-dragover");
    });
  }
  dropzone.addEventListener("drop", (e) => {
    const file = e.dataTransfer?.files?.[0];
    if (!file) return;
    uploadedFile = file;
    for (const btn of sampleBtns) btn.setAttribute("aria-pressed", "false");
    void runInspection();
  });

  // Runtime guide tabs (progressive enhancement: all panels stay visible without JS)
  const tabs = [...document.querySelectorAll(".guide-tab")];
  const panels = [...document.querySelectorAll(".guide-panel")];

  function selectTab(activeTab) {
    const targetId = activeTab.getAttribute("aria-controls");
    for (const t of tabs) t.setAttribute("aria-selected", String(t === activeTab));
    for (const p of panels) p.hidden = p.id !== targetId;
  }

  if (tabs.length > 0) {
    selectTab(tabs[0]);
    for (const t of tabs) {
      t.addEventListener("click", () => selectTab(t));
    }
  }

  // Copy buttons
  for (const btn of document.querySelectorAll("[data-copy-target]")) {
    btn.addEventListener("click", async () => {
      const target = document.getElementById(btn.dataset.copyTarget);
      if (!target) return;
      const original = btn.textContent;
      try {
        await navigator.clipboard.writeText(target.textContent ?? "");
        btn.textContent = "Copied";
        setTimeout(() => {
          btn.textContent = original;
        }, 1200);
      } catch {
        btn.textContent = "Select text";
        setTimeout(() => {
          btn.textContent = original;
        }, 1200);
      }
    });
  }

  // Rejection code table filter
  const searchInput = document.getElementById("code-search");
  const catButtons = [...document.querySelectorAll(".filter-pills .sample-btn")];
  const codeRows = [...document.querySelectorAll("#codes-table tbody tr")];
  const codeCount = document.getElementById("code-count");
  let activeCat = "all";

  function applyCodeFilter() {
    const q = (searchInput.value ?? "").trim().toLowerCase();
    let visible = 0;
    for (const row of codeRows) {
      const matchCat = activeCat === "all" || row.dataset.cat === activeCat;
      const matchText = q === "" || (row.textContent ?? "").toLowerCase().includes(q);
      const show = matchCat && matchText;
      row.hidden = !show;
      if (show) visible++;
    }
    codeCount.textContent = `${visible} ${visible === 1 ? "code" : "codes"}`;
  }

  searchInput.addEventListener("input", applyCodeFilter);
  for (const btn of catButtons) {
    btn.addEventListener("click", () => {
      activeCat = btn.dataset.cat;
      for (const other of catButtons) {
        other.setAttribute("aria-pressed", String(other === btn));
      }
      applyCodeFilter();
    });
  }

  // Boot the live bundle
  loadBlobguard()
    .then((mod) => {
      createGuard = mod.createGuard;
      void runInspection();
    })
    .catch((err) => {
      errorBox.hidden = false;
      errorBox.textContent =
        "Could not load the browser bundle. Build with `npm run build` before previewing locally. " +
        (err instanceof Error ? err.message : String(err));
    });
}

if (typeof document !== "undefined") {
  initBrowserUi();
}
