import { defineConfig } from "vitepress";

export default defineConfig({
  title: "blobguard",
  description:
    "Zero-dependency, universal TypeScript pre-flight security validator for untrusted file uploads.",
  base: "/blobguard/",
  cleanUrls: true,
  appearance: "dark",
  head: [["link", { rel: "icon", type: "image/svg+xml", href: "/blobguard/logo.svg" }]],
  themeConfig: {
    logo: "/logo.svg",
    search: {
      provider: "local",
    },
    nav: [
      { text: "Guide", link: "/guide/getting-started", activeMatch: "^/guide/" },
      { text: "Reference", link: "/reference/api", activeMatch: "^/reference/" },
      { text: "Playground", link: "/playground" },
      {
        text: "Changelog",
        link: "https://github.com/szwedzik/blobguard/blob/main/CHANGELOG.md",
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
    socialLinks: [{ icon: "github", link: "https://github.com/szwedzik/blobguard" }],
    editLink: {
      pattern: "https://github.com/szwedzik/blobguard/edit/main/docs/:path",
      text: "Edit this page on GitHub",
    },
    outline: {
      level: [2, 3],
    },
    footer: {
      message: "Released under the MIT License.",
      copyright: "Copyright © 2026 szwedzik",
    },
  },
  vite: {
    server: {
      fs: {
        allow: [".."],
      },
    },
  },
});
