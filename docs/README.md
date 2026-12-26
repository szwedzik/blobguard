# blobguard documentation site

Source of <https://szwedzik.github.io/blobguard/>, built with [VitePress](https://vitepress.dev/).

```bash
cd docs
npm install
npm run dev
```

This folder has its own `package.json`, so the library keeps zero dependencies. The playground uses
the published [`blobguard`](https://www.npmjs.com/package/blobguard) package and shows what users
install. After a release, run `npm install blobguard@latest` here (Dependabot also opens the PR).

To preview unreleased library changes without committing anything:

```bash
npm run build && npm link            # in the repository root
cd docs && npm link blobguard        # undo with: npm install
```

## LLM-friendly output

`npm run build` also writes `/llms.txt`, `/llms-full.txt` and a Markdown copy of every page, following
[llmstxt.org](https://llmstxt.org/). `.vitepress/llms.mjs` generates them, so never edit them by hand.
Give every page a `description` in its frontmatter: it is used for search results and `llms.txt`.

Merges to `main` that touch `docs/` deploy through
[`.github/workflows/docs.yml`](../.github/workflows/docs.yml).
