// Generates LLM-friendly output at build time, following https://llmstxt.org/:
//   /llms.txt       index: summary, usage rules for assistants, links to every page's Markdown
//   /llms-full.txt  every page concatenated
//   /<page>.md      clean Markdown copy of each page (no frontmatter, Vue components or containers)
import fs from "node:fs/promises";
import path from "node:path";
import { createContentLoader } from "vitepress";

const CONTAINER_TYPES = new Set(["tip", "info", "warning", "danger", "details", "note"]);
const COMPONENT_LINE =
  /^\s*<\/?[A-Z][A-Za-z]*(\s[^>]*)?\/?>\s*$|^\s*<\/?(?:ClientOnly|template)(\s[^>]*)?>\s*$/;

const LLMS_INTRO = `## When to use blobguard

- Use it when an app accepts PNG, JPEG, WebP, GIF, SVG, PDF or ZIP uploads from people it does not trust, before the file reaches sharp, an archive extractor, a PDF renderer or object storage.
- It fits Next.js, Express with Multer, Hono, Cloudflare Workers, Bun, Deno and browser pre-checks.
- Do not use it to identify other formats (video, audio, Office files): use \`file-type\`. To clean an SVG instead of rejecting it, use DOMPurify. To find malware, use an antivirus such as ClamAV.

## How to use blobguard

- Install: \`npm install blobguard\` (zero runtime dependencies; ESM + CJS; Node.js 18+, Bun, Deno, Cloudflare Workers, browsers).
- \`import { createGuard } from "blobguard"\` builds an immutable guard from a policy. \`maxBytes\` and \`allow\` are required; every other check is on by default.
- Web \`File\`/\`Blob\`: call \`await guard.inspectBlob(file)\`. It checks \`blob.size\` before reading any bytes.
- Bytes already in memory (\`Uint8Array\`/\`Buffer\`): call \`guard.inspect(bytes, { filename, declaredMime })\`.
- Files on disk (Node.js): \`import { inspectFilePath } from "blobguard/node"\`, then \`await inspectFilePath(guard, path, { filename, declaredMime })\`.
- Always branch on \`verdict.ok\`. On rejection use \`verdict.code\` (a stable \`RejectionCode\`) for logic and HTTP status, not \`verdict.message\`.
- blobguard detects the type from bytes; never trust the client's \`Content-Type\` or extension. Pass them as \`declaredMime\`/\`filename\` so mismatches are rejected.
- It is a pre-flight check, not a sanitizer or antivirus: still store uploads under generated keys, serve them from a separate origin, and re-encode images.
`;

/**
 * Convert VitePress Markdown to plain Markdown: drop frontmatter-only syntax, Vue components,
 * and turn custom containers into blockquotes. Code blocks are left untouched.
 *
 * @param {string} source - Page Markdown without frontmatter.
 * @param {string} pageUrl - Absolute URL of the rendered page (used for interactive components).
 * @returns {string} Clean Markdown.
 */
function toPlainMarkdown(source, pageUrl) {
  const output = [];
  let fence; // the opening fence of the code block we are in, if any
  let quoteDepth = 0; // > 0 while inside a container rendered as a blockquote
  let notedComponent = false;
  const openContainers = []; // "quote" or "plain" per open ::: block

  for (const line of source.split("\n")) {
    const trimmed = line.trim();
    if (fence !== undefined) {
      output.push(quoteDepth > 0 ? `> ${line}` : line);
      if (trimmed.startsWith(fence) && trimmed.slice(fence.length).trim() === "") fence = undefined;
      continue;
    }
    if (trimmed.startsWith("```") || trimmed.startsWith("~~~")) {
      fence = trimmed.slice(0, trimmed.search(/[^`~]|$/));
      const opener = line.replace(/\s*\[[^\]]*\]\s*$/, ""); // drop code-group tab labels like [npm]
      output.push(quoteDepth > 0 ? `> ${opener}` : opener);
      continue;
    }
    if (trimmed.startsWith(":::")) {
      const [type = "", ...titleWords] = trimmed.slice(3).trim().split(/\s+/);
      if (type === "") {
        if (openContainers.pop() === "quote") quoteDepth--;
        continue;
      }
      if (CONTAINER_TYPES.has(type)) {
        const title = titleWords.join(" ") || type[0].toUpperCase() + type.slice(1);
        output.push(`> **${title}**`, ">");
        openContainers.push("quote");
        quoteDepth++;
      } else {
        openContainers.push("plain"); // e.g. code-group: keep the contents, drop the wrapper
      }
      continue;
    }
    if (COMPONENT_LINE.test(line)) {
      if (!notedComponent) output.push(`_Interactive component: open ${pageUrl} in a browser._`);
      notedComponent = true;
      continue;
    }
    output.push(quoteDepth > 0 ? (line === "" ? ">" : `> ${line}`) : line);
  }
  return output
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

/**
 * Render the home page's hero and feature frontmatter as Markdown.
 *
 * @param {Record<string, any>} frontmatter - Parsed frontmatter of `index.md`.
 * @returns {string} Markdown heading, tagline and feature list.
 */
function homeFrontmatterToMarkdown(frontmatter) {
  const { hero = {}, features = [] } = frontmatter;
  const lines = [`# ${hero.name}: ${hero.text}`, "", hero.tagline ?? "", "", "## Features", ""];
  for (const feature of features) lines.push(`- **${feature.title}**: ${feature.details}`);
  return lines.join("\n");
}

/**
 * Strip a leading YAML frontmatter block.
 *
 * @param {string} source - Raw page source.
 * @returns {string} The source without frontmatter.
 */
function stripFrontmatter(source) {
  const normalized = source.replaceAll("\r\n", "\n");
  if (!normalized.startsWith("---\n")) return normalized;
  const end = normalized.indexOf("\n---\n", 4);
  return end < 0 ? normalized : normalized.slice(end + 5);
}

/**
 * Write `llms.txt`, `llms-full.txt` and one `.md` file per page into the build output.
 *
 * @param {import("vitepress").SiteConfig} siteConfig - Resolved VitePress config (from `buildEnd`).
 * @param {string} siteUrl - Absolute site URL ending in `/`.
 * @returns {Promise<void>}
 */
export async function writeLlmsFiles(siteConfig, siteUrl) {
  const loaded = await createContentLoader("**/*.md", { includeSrc: true }).load();
  const sitePages = new Set(siteConfig.pages); // respects srcExclude, unlike the loader glob
  const pagesByUrl = new Map();
  for (const page of loaded) {
    // page.url is "/", "/guide/pipeline", ... (cleanUrls, no base)
    const route = page.url.replace(/^\//, "").replace(/\.html$/, "");
    const markdownPath = route === "" ? "index.md" : `${route}.md`;
    if (!sitePages.has(markdownPath)) continue;
    const pageUrl = siteUrl + route;
    let body = toPlainMarkdown(stripFrontmatter(page.src ?? ""), pageUrl);
    if (page.frontmatter.layout === "home") {
      body = `${homeFrontmatterToMarkdown(page.frontmatter)}\n\n${body}`.trim();
    } else if (route === "") {
      const { title, description } = siteConfig.site;
      body = `# ${title}\n\n${page.frontmatter.description ?? description}\n\n${body}`.trim();
    }
    const markdown = `${body}\n\n---\n\nSource: ${pageUrl}\n`;
    await fs.mkdir(path.dirname(path.join(siteConfig.outDir, markdownPath)), { recursive: true });
    await fs.writeFile(path.join(siteConfig.outDir, markdownPath), markdown);
    pagesByUrl.set(`/${route}`, {
      markdown,
      markdownUrl: siteUrl + markdownPath,
      description: page.frontmatter.description ?? "",
    });
  }

  const { title, description, themeConfig } = siteConfig.site;
  const sections = [];
  const ordered = [];
  for (const group of themeConfig.sidebar) {
    const links = [];
    for (const item of group.items) {
      const page = pagesByUrl.get(item.link);
      if (page === undefined) throw new Error(`llms.txt: no page for sidebar link ${item.link}`);
      links.push(`- [${item.text}](${page.markdownUrl}): ${page.description}`);
      ordered.push(page);
    }
    sections.push({ heading: group.text, links });
  }

  const core = sections.filter((section) => section.heading !== "Interactive");
  const optional = sections.filter((section) => section.heading === "Interactive").flatMap((s) => s.links);
  const llmsTxt = [
    `# ${title}`,
    "",
    `> ${description} Inspects raw bytes before files reach image decoders, archive extractors, PDF renderers, or object storage.`,
    "",
    LLMS_INTRO,
    ...core.flatMap((section) => [`## ${section.heading}`, "", ...section.links, ""]),
    "## Optional",
    "",
    ...optional,
    `- [Full documentation](${siteUrl}llms-full.txt): every page above in one file`,
    "- [Source code](https://github.com/szwedzik/blobguard): GitHub repository, README and SECURITY.md",
    "- [npm package](https://www.npmjs.com/package/blobguard): published versions",
    "",
  ].join("\n");
  await fs.writeFile(path.join(siteConfig.outDir, "llms.txt"), llmsTxt);

  const home = pagesByUrl.get("/");
  const fullPages = [home, ...ordered].filter((page) => page !== undefined);
  await fs.writeFile(
    path.join(siteConfig.outDir, "llms-full.txt"),
    fullPages.map((page) => page.markdown).join("\n\n"),
  );
}
