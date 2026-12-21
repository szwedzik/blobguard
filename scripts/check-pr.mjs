#!/usr/bin/env node
/**
 * Enforce `.github/pull_request_template.md` on pull requests.
 *
 * Usage (CI): PR_TITLE=... PR_BODY=... node scripts/check-pr.mjs
 *
 * The title and body are read from environment variables, never interpolated into
 * shell text, so a hostile PR description cannot inject commands into the workflow.
 */

import { isValidHeader } from "./check-commit-msg.mjs";

/** Headings every PR description must keep from the template. */
const REQUIRED_SECTIONS = ["## Summary", "## Type of change", "## Security impact", "## Checklist"];
/** Sections that must contain text after HTML comments are removed. */
const FREE_TEXT_SECTIONS = ["## Summary", "## Security impact"];
const HTML_COMMENT_OPEN = "<!--";
const HTML_COMMENT_CLOSE = "-->";
/** Process exit code signalling an invalid pull request. */
const EXIT_INVALID = 1;

/**
 * Remove `<!-- ... -->` template hints with a linear scan.
 *
 * @param {string} text - PR description.
 * @returns {string} The description without HTML comments (an unclosed comment drops the rest).
 */
function stripHtmlComments(text) {
  let result = "";
  let cursor = 0;
  for (;;) {
    const openIndex = text.indexOf(HTML_COMMENT_OPEN, cursor);
    if (openIndex < 0) return result + text.slice(cursor);
    result += text.slice(cursor, openIndex);
    const closeIndex = text.indexOf(HTML_COMMENT_CLOSE, openIndex + HTML_COMMENT_OPEN.length);
    if (closeIndex < 0) return result;
    cursor = closeIndex + HTML_COMMENT_CLOSE.length;
  }
}

/**
 * Split a Markdown description into `## ` sections.
 *
 * @param {string} body - PR description without HTML comments, `\n` line endings.
 * @returns {Map<string, string>} Section heading (e.g. `"## Summary"`) → section text.
 */
function readSections(body) {
  const sections = new Map();
  let heading;
  let lines = [];
  for (const line of body.split("\n")) {
    if (line.startsWith("## ")) {
      if (heading !== undefined) sections.set(heading, lines.join("\n"));
      heading = line.trim();
      lines = [];
    } else {
      lines.push(line);
    }
  }
  if (heading !== undefined) sections.set(heading, lines.join("\n"));
  return sections;
}

/**
 * Count task-list items in a section.
 *
 * @param {string} sectionText - Text of one section.
 * @returns {{ checked: number, unchecked: number }} Number of `- [x]` and `- [ ]` items.
 */
function countCheckboxes(sectionText) {
  let checked = 0;
  let unchecked = 0;
  for (const line of sectionText.split("\n")) {
    const item = line.trim().toLowerCase();
    if (item.startsWith("- [x]")) checked++;
    else if (item.startsWith("- [ ]")) unchecked++;
  }
  return { checked, unchecked };
}

/**
 * Validate a pull request title and description against the template rules.
 *
 * @param {string} title - Pull request title (becomes the squash-merge commit header).
 * @param {string} rawBody - Pull request description.
 * @returns {string[]} Human-readable problems; empty when the PR is valid.
 */
function validatePullRequest(title, rawBody) {
  const problems = [];
  if (!isValidHeader(title)) {
    // The untrusted title is not echoed back into a workflow command.
    problems.push(
      'The PR title is not a Conventional Commit header, e.g. "fix(zip): reject overlapping entries".',
    );
  }

  const sections = readSections(stripHtmlComments(rawBody.replaceAll("\r\n", "\n")));
  for (const heading of REQUIRED_SECTIONS) {
    if (!sections.has(heading))
      problems.push(`Missing the "${heading}" section from the PR template.`);
  }
  for (const heading of FREE_TEXT_SECTIONS) {
    if (sections.has(heading) && sections.get(heading).trim() === "") {
      problems.push(`The "${heading}" section is empty (write "None" if nothing applies).`);
    }
  }

  const typeOfChange = countCheckboxes(sections.get("## Type of change") ?? "");
  if (sections.has("## Type of change") && typeOfChange.checked === 0) {
    problems.push('Tick at least one box under "## Type of change".');
  }
  const checklist = countCheckboxes(sections.get("## Checklist") ?? "");
  if (sections.has("## Checklist") && (checklist.checked === 0 || checklist.unchecked > 0)) {
    problems.push(`Tick every box under "## Checklist" (${checklist.unchecked} unticked).`);
  }
  return problems;
}

const problems = validatePullRequest(process.env.PR_TITLE ?? "", process.env.PR_BODY ?? "");
if (problems.length > 0) {
  for (const problem of problems) console.error(`::error::${problem}`);
  process.exit(EXIT_INVALID);
}
console.log("PR title and description follow the template.");
