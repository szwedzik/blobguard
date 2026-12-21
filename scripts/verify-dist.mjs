import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const cwd = process.cwd();

// 1. package.json dependency rules
const pkg = JSON.parse(fs.readFileSync(path.join(cwd, "package.json"), "utf8"));
if (pkg.dependencies && Object.keys(pkg.dependencies).length > 0) {
  throw new Error("Non-empty dependencies in package.json: " + JSON.stringify(pkg.dependencies));
}
const allowedDev = new Set([
  "typescript",
  "tsdown",
  "vitest",
  "@types/node",
  "prettier",
  "fast-check",
  "@vitest/coverage-v8",
]);
for (const k of Object.keys(pkg.devDependencies ?? {})) {
  if (!allowedDev.has(k)) throw new Error("Disallowed devDependency: " + k);
}

// 2. dist/index.js and dist/index.cjs isolation checks
function stripCommentsAndStrings(code) {
  return code
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\/\/[^\n]*/g, "")
    .replace(/"(?:\\.|[^"\\])*"/g, '""')
    .replace(/'(?:\\.|[^'\\])*'/g, "''")
    .replace(/`(?:\\.|[^`\\])*`/g, "``");
}

for (const rel of ["dist/index.js", "dist/index.cjs"]) {
  const src = fs.readFileSync(path.join(cwd, rel), "utf8");
  if (/node:/i.test(src)) throw new Error(rel + " contains node: reference");
  if (/^\s*import\s+/m.test(src)) throw new Error(rel + " contains import statement");
  if (/\brequire\s*\(/m.test(src)) throw new Error(rel + " contains require() call");
  const codeOnly = stripCommentsAndStrings(src);
  if (/\bBuffer\b/.test(codeOnly)) throw new Error(rel + " references Buffer identifier in code");
}

// 3. Declaration files exist and preserve TSDoc comments on public APIs
for (const rel of ["dist/index.d.ts", "dist/index.d.cts"]) {
  const dts = fs.readFileSync(path.join(cwd, rel), "utf8");
  if (!dts.includes("Create an immutable, reusable upload validator")) {
    throw new Error(rel + " is missing TSDoc comment for createGuard");
  }
  if (!dts.includes("createGuard")) {
    throw new Error(rel + " is missing createGuard export");
  }
}

for (const rel of ["dist/node.d.ts", "dist/node.d.cts"]) {
  const dts = fs.readFileSync(path.join(cwd, rel), "utf8");
  if (!dts.includes("Inspect a regular file on disk")) {
    throw new Error(rel + " is missing TSDoc comment for inspectFilePath");
  }
  if (!dts.includes("inspectFilePath")) {
    throw new Error(rel + " is missing inspectFilePath export");
  }
}

// 4. src/ static invariants: zero node:* outside src/node.ts, and 3-arg DataView only
function walkFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkFiles(full));
    else if (entry.isFile() && full.endsWith(".ts")) out.push(full);
  }
  return out;
}

const srcFiles = walkFiles(path.join(cwd, "src"));
const nodeEntry = path.join(cwd, "src", "node.ts");
let dataViewCount = 0;

for (const file of srcFiles) {
  const text = fs.readFileSync(file, "utf8");
  if (file !== nodeEntry) {
    if (/from\s+["']node:/m.test(text) || /import\s*\(\s*["']node:/m.test(text)) {
      throw new Error("node:* import found outside src/node.ts: " + file);
    }
  }
  const matches = text.match(/new DataView\s*\([^)]*\)/g) ?? [];
  for (const m of matches) {
    dataViewCount++;
    const expected = "new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)";
    if (m !== expected) {
      throw new Error(`Unexpected DataView constructor in ${file}: ${m}`);
    }
  }
}
if (dataViewCount !== 1) {
  throw new Error(`Expected exactly 1 DataView constructor in src/, found ${dataViewCount}`);
}

// 5. ESM and CJS load + end-to-end smoke tests
const esmRoot = await import(pathToFileURL(path.join(cwd, "dist/index.js")).href);
const esmNode = await import(pathToFileURL(path.join(cwd, "dist/node.js")).href);
if (typeof esmRoot.createGuard !== "function") throw new Error("ESM createGuard missing");
if (typeof esmNode.inspectFilePath !== "function") throw new Error("ESM inspectFilePath missing");

const require = createRequire(import.meta.url);
const cjsRoot = require(path.join(cwd, "dist/index.cjs"));
const cjsNode = require(path.join(cwd, "dist/node.cjs"));
if (typeof cjsRoot.createGuard !== "function") throw new Error("CJS createGuard missing");
if (typeof cjsNode.inspectFilePath !== "function") throw new Error("CJS inspectFilePath missing");

const svgBytes = new TextEncoder().encode(
  '<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>',
);
const esmGuard = esmRoot.createGuard({ maxBytes: 1024, allow: ["image/svg+xml"] });
const cjsGuard = cjsRoot.createGuard({ maxBytes: 1024, allow: ["image/svg+xml"] });
const tmpFile = path.join(os.tmpdir(), "blobguard-smoke-" + process.pid + ".svg");
fs.writeFileSync(tmpFile, svgBytes);
try {
  const v1 = esmGuard.inspect(svgBytes, { filename: "a.svg", declaredMime: "image/svg+xml" });
  const v2 = await esmNode.inspectFilePath(esmGuard, tmpFile, { filename: "a.svg" });
  const v3 = cjsGuard.inspect(svgBytes, { filename: "a.svg", declaredMime: "image/svg+xml" });
  const v4 = await cjsNode.inspectFilePath(cjsGuard, tmpFile, { filename: "a.svg" });
  if (!v1.ok || !v2.ok || !v3.ok || !v4.ok) {
    throw new Error("Smoke check failed: " + JSON.stringify({ v1, v2, v3, v4 }));
  }
} finally {
  fs.rmSync(tmpFile, { force: true });
}

// 6. Maintainability caps: keep src/ readable for a solo developer
const MAX_CODE_FILE_LINES = 500;
const MAX_FUNCTION_LINES = 90;
const typesFile = path.join(cwd, "src", "types.ts");
for (const file of srcFiles) {
  const lines = fs.readFileSync(file, "utf8").split(/\r?\n/);
  if (file !== typesFile && lines.length > MAX_CODE_FILE_LINES) {
    throw new Error(
      `File exceeds ${MAX_CODE_FILE_LINES}-line maintainability cap (${lines.length} lines): ${file}`,
    );
  }
  for (let i = 0; i < lines.length; i++) {
    const match = lines[i].match(/^(?:export\s+)?(?:async\s+)?function\s+(\w+)/);
    if (!match) continue;
    let depth = 0;
    let started = false;
    let end = i;
    for (let j = i; j < lines.length; j++) {
      const code = lines[j].replace(/\/\/.*$/, "").replace(/(["'`])(?:\\.|(?!\1).)*\1/g, "");
      for (const ch of code) {
        if (ch === "{") {
          depth++;
          started = true;
        } else if (ch === "}") {
          depth--;
        }
      }
      if (started && depth === 0) {
        end = j;
        break;
      }
    }
    const fnLines = end - i + 1;
    if (fnLines > MAX_FUNCTION_LINES) {
      throw new Error(
        `Function ${match[1]} exceeds ${MAX_FUNCTION_LINES}-line cap (${fnLines} lines) in ${file}:${i + 1}`,
      );
    }
  }
}

console.log(`CHECK_1_DEPS: OK (0 runtime deps, ${allowedDev.size} allowed devDeps)`);
console.log(
  "CHECK_2_DIST_ISOLATION: OK (zero node:, import, require, or Buffer identifier in dist/index.{js,cjs})",
);
console.log("CHECK_3_DTS_TSDOC: OK (dist/{index,node}.d.{ts,cts} present with TSDoc)");
console.log("CHECK_4_SRC_INVARIANTS: OK (zero node:* outside src/node.ts, 1 safe 3-arg DataView)");
console.log("CHECK_5_ESM_CJS_SMOKE: OK (ESM + CJS loaded and passed inspect + inspectFilePath)");
console.log(
  "CHECK_6_MAINTAINABILITY: OK (all src code files <= 500 lines, all functions <= 90 lines)",
);
console.log("ALL_VERIFICATIONS_PASSED");
