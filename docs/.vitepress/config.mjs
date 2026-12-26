import fs from "node:fs";
import { defineConfig } from "vitepress";
import { writeLlmsFiles } from "./llms.mjs";

const BLOBGUARD_VERSION = JSON.parse(
  fs.readFileSync(new URL("../node_modules/blobguard/package.json", import.meta.url), "utf8"),
).version;

const BASE = "/blobguard/";
const SITE_URL = `https://szwedzik.github.io${BASE}`;
const SITE_TITLE = "blobguard";
const SITE_DESCRIPTION =
  "Zero-dependency, universal TypeScript pre-flight security validator for untrusted file uploads.";

/**
 * Route of a page relative to the site root, matching `cleanUrls` (`index.md` → `""`).
 *
 * @param {string} relativePath - Page source path such as `guide/pipeline.md`.
 * @returns {string} Route such as `guide/pipeline`.
 */
function routeOf(relativePath) {
  return relativePath.replace(/(^|\/)index\.md$/, "$1").replace(/\.md$/, "");
}

export default defineConfig({
  lang: "en-US",
  title: SITE_TITLE,
  description: SITE_DESCRIPTION,
  base: BASE,
  cleanUrls: true,
  lastUpdated: true,
  srcExclude: ["README.md", "CONTRIBUTING.md", "SECURITY.md"],
  appearance: "dark",
  sitemap: { hostname: SITE_URL },
  vite: {
    define: {
      __BLOBGUARD_VERSION__: JSON.stringify(BLOBGUARD_VERSION),
    },
  },
  head: [
    ["link", { rel: "icon", type: "image/svg+xml", href: `${BASE}logo.svg` }],
    ["meta", { name: "theme-color", content: "#0f172a" }],
    ["meta", { property: "og:site_name", content: SITE_TITLE }],
    ["meta", { property: "og:type", content: "website" }],
    ["meta", { property: "og:image", content: `${SITE_URL}og.png` }],
    ["meta", { property: "og:image:width", content: "1200" }],
    ["meta", { property: "og:image:height", content: "630" }],
    ["meta", { property: "og:image:alt", content: "blobguard: validate untrusted file uploads" }],
    ["meta", { name: "twitter:card", content: "summary_large_image" }],
    ["link", { rel: "alternate", type: "text/plain", title: "llms.txt", href: `${BASE}llms.txt` }],
  ],

  // Per-page canonical URL, Open Graph/Twitter tags, and a link to the page's Markdown copy.
  transformHead({ pageData, title, description }) {
    const route = routeOf(pageData.relativePath);
    const pageUrl = SITE_URL + route;
    const markdownUrl = SITE_URL + (route === "" ? "index.md" : `${route}.md`);
    const head = [
      ["link", { rel: "canonical", href: pageUrl }],
      ["link", { rel: "alternate", type: "text/markdown", href: markdownUrl }],
      ["meta", { property: "og:url", content: pageUrl }],
      ["meta", { property: "og:title", content: title }],
      ["meta", { property: "og:description", content: description }],
      ["meta", { name: "twitter:title", content: title }],
      ["meta", { name: "twitter:description", content: description }],
    ];
    if (route === "") {
      const structuredData = {
        "@context": "https://schema.org",
        "@type": "SoftwareSourceCode",
        name: SITE_TITLE,
        description: SITE_DESCRIPTION,
        url: SITE_URL,
        codeRepository: "https://github.com/szwedzik/blobguard",
        programmingLanguage: "TypeScript",
        runtimePlatform: ["Node.js", "Bun", "Deno", "Cloudflare Workers", "Web browsers"],
        license: "https://opensource.org/licenses/MIT",
        softwareVersion: BLOBGUARD_VERSION,
        author: { "@type": "Person", name: "Paweł Łukasiewicz" },
      };
      head.push(["script", { type: "application/ld+json" }, JSON.stringify(structuredData)]);
    }
    return head;
  },

  async buildEnd(siteConfig) {
    await writeLlmsFiles(siteConfig, SITE_URL);
  },

  themeConfig: {
    logo: "/logo.svg",
    search: {
      provider: "local",
    },
    nav: [
      { text: "Guide", link: "/guide/getting-started", activeMatch: "^/guide/" },
      {
        text: "How-To",
        items: [
          { text: "Next.js", link: "/guide/nextjs-file-upload-validation" },
          { text: "Express + Multer", link: "/guide/express-multer-file-validation" },
          { text: "Hono + Cloudflare Workers", link: "/guide/hono-cloudflare-workers-uploads" },
          { text: "Prevent SVG XSS", link: "/guide/svg-upload-xss" },
          { text: "Zip Bombs & Zip Slip", link: "/guide/zip-bomb-zip-slip" },
          { text: "file-type vs blobguard", link: "/guide/file-type-vs-blobguard" },
        ],
      },
      { text: "Reference", link: "/reference/api", activeMatch: "^/reference/" },
      { text: "Playground", link: "/playground" },
      {
        text: `v${BLOBGUARD_VERSION}`,
        items: [
          {
            text: "Changelog",
            link: "https://github.com/szwedzik/blobguard/blob/main/CHANGELOG.md",
          },
          {
            text: "Releases",
            link: "https://github.com/szwedzik/blobguard/releases",
          },
          {
            text: "Roadmap",
            link: "https://github.com/szwedzik/blobguard/blob/main/ROADMAP.md",
          },
        ],
      },
    ],
    sidebar: [
      {
        text: "Guide",
        items: [
          { text: "Getting Started", link: "/guide/getting-started" },
          { text: "Fail-Closed Pipeline", link: "/guide/pipeline" },
          { text: "Supported Formats", link: "/guide/formats" },
          { text: "Security Model", link: "/guide/security-model" },
          { text: "Troubleshooting", link: "/guide/troubleshooting" },
        ],
      },
      {
        text: "How-To",
        items: [
          { text: "Next.js", link: "/guide/nextjs-file-upload-validation" },
          { text: "Express + Multer", link: "/guide/express-multer-file-validation" },
          { text: "Hono + Cloudflare Workers", link: "/guide/hono-cloudflare-workers-uploads" },
          { text: "Prevent SVG XSS", link: "/guide/svg-upload-xss" },
          { text: "Zip Bombs & Zip Slip", link: "/guide/zip-bomb-zip-slip" },
          { text: "file-type vs blobguard", link: "/guide/file-type-vs-blobguard" },
        ],
      },
      {
        text: "Reference",
        items: [
          { text: "API & Types", link: "/reference/api" },
          { text: "Policy Options", link: "/reference/policy" },
          { text: "Rejection Codes", link: "/reference/rejection-codes" },
        ],
      },
      {
        text: "Interactive",
        items: [{ text: "Live Playground", link: "/playground" }],
      },
    ],
    socialLinks: [
      { icon: "github", link: "https://github.com/szwedzik/blobguard" },
      { icon: "npm", link: "https://www.npmjs.com/package/blobguard" },
    ],
    editLink: {
      pattern: "https://github.com/szwedzik/blobguard/edit/main/docs/:path",
      text: "Edit this page on GitHub",
    },
    outline: {
      level: [2, 3],
    },
    footer: {
      message: "Released under the MIT License.",
      copyright: "Copyright © 2026 Paweł Łukasiewicz",
    },
  },
});
