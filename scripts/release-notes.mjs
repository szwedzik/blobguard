/**
 * Generates structured Markdown release notes for a GitHub Release.
 *
 * Usage:
 *   node scripts/release-notes.mjs <version> [prevTag]
 *
 * Behavior:
 * 1. If `CHANGELOG.md` contains a `## [<version>]` section, uses that curated body.
 * 2. Otherwise, inspects commits in `<prevTag>..HEAD` (skipping `chore(release):`
 *    commits) and groups them into clean Conventional Commit sections.
 * 3. Always appends an Install snippet and a Full Changelog compare link.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const REPO_URL = "https://github.com/szwedzik/blobguard";

const rawVersion = process.argv[2];
if (!rawVersion) {
  console.error("Usage: node scripts/release-notes.mjs <version> [prevTag]");
  process.exit(1);
}

const version = rawVersion.replace(/^v/, "");
const tag = `v${version}`;
const prevTag = process.argv[3] || "";

function extractChangelogSection(targetVersion) {
  const changelogPath = path.join(process.cwd(), "CHANGELOG.md");
  if (!fs.existsSync(changelogPath)) return undefined;

  const content = fs.readFileSync(changelogPath, "utf8");
  const lines = content.split(/\r?\n/);
  const escaped = targetVersion.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const headerRe = new RegExp(`^## \\[${escaped}\\](?:\\s+-\\s+.*)?$`);

  let start = -1;
  let end = lines.length;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    if (start < 0) {
      if (headerRe.test(line.trim())) start = i + 1;
    } else if (/^## \[/.test(line.trim())) {
      end = i;
      break;
    }
  }
  if (start < 0) return undefined;

  const body = lines.slice(start, end).join("\n").trim();
  return body.length > 0 ? body : undefined;
}

function getCommits(fromTag) {
  const range = fromTag ? `${fromTag}..HEAD` : "HEAD";
  const output = execFileSync(
    "git",
    ["log", range, "--pretty=format:%H%x1f%s%x1f%b%x1e"],
    { encoding: "utf8" },
  );

  return output
    .split("\x1e")
    .map((entry) => entry.trim())
    .filter(Boolean)
    .map((entry) => {
      const [hash = "", subject = "", body = ""] = entry.split("\x1f");
      return {
        shortHash: hash.slice(0, 7),
        subject: subject.trim(),
        body: body.trim(),
      };
    })
    .filter(
      (c) =>
        c.subject.length > 0 &&
        !c.subject.startsWith("chore(release):"),
    );
}

function generateFromCommits(fromTag) {
  const commits = getCommits(fromTag);
  const groups = {
    breaking: [],
    feat: [],
    fix: [],
    perf: [],
    docs: [],
    other: [],
  };

  const convRe = /^([a-z]+)(?:\(([^)]+)\))?(!)?:\s*(.+)$/;

  for (const commit of commits) {
    const match = convRe.exec(commit.subject);
    const hasBreakingBody = /^BREAKING CHANGE:/m.test(commit.body);
    const shaLink = `([\`${commit.shortHash}\`](${REPO_URL}/commit/${commit.shortHash}))`;

    if (match) {
      const [, type = "", scope = "", bang = "", desc = ""] = match;
      const prefix = scope ? `**${scope}:** ` : "";
      const line = `- ${prefix}${desc.trim()} ${shaLink}`;

      if (bang === "!" || hasBreakingBody) {
        groups.breaking.push(line);
      } else if (type === "feat") {
        groups.feat.push(line);
      } else if (type === "fix") {
        groups.fix.push(line);
      } else if (type === "perf") {
        groups.perf.push(line);
      } else if (type === "docs") {
        groups.docs.push(line);
      } else {
        groups.other.push(line);
      }
    } else {
      const line = `- ${commit.subject} ${shaLink}`;
      if (hasBreakingBody) {
        groups.breaking.push(line);
      } else {
        groups.other.push(line);
      }
    }
  }

  const sections = [];
  const definitions = [
    ["Breaking Changes", groups.breaking],
    ["Features", groups.feat],
    ["Bug Fixes", groups.fix],
    ["Performance", groups.perf],
    ["Documentation & Types", groups.docs],
    ["Maintenance & CI", groups.other],
  ];

  for (const [heading, items] of definitions) {
    if (items.length > 0) {
      sections.push(`### ${heading}\n\n${items.join("\n")}`);
    }
  }

  if (sections.length === 0) {
    return "Maintenance release.";
  }
  return sections.join("\n\n");
}

const curated = extractChangelogSection(version);
const mainBody = curated ?? generateFromCommits(prevTag);

const footerParts = [
  `### Install\n\n\`\`\`bash\nnpm install blobguard@${version}\n\`\`\``,
  prevTag
    ? `**Full Changelog**: ${REPO_URL}/compare/${prevTag}...${tag}`
    : `**Documentation**: https://szwedzik.github.io/blobguard-docs/`,
];

process.stdout.write(`${mainBody}\n\n${footerParts.join("\n\n")}\n`);
