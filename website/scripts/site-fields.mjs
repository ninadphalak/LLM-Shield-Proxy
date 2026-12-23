// Values the site reads from outside `website/` at build time, checked before they reach a page.
//
// Both inputs come from people other than the maintainer of the page: the adopters table is
// edited by pull requests from anyone, and the form URL decides where a reader's email address
// is sent. So each is reduced to plain strings here, and a link is kept only when it is a plain
// https URL. React escapes the strings when it renders them.

import {readdirSync, readFileSync} from 'node:fs';
import {join} from 'node:path';

export const ADOPTERS_START = '<!-- adopters:start -->';
export const ADOPTERS_END = '<!-- adopters:end -->';

const HTTPS_URL = /^https:\/\/[^\s"'<>()[\]]+$/;

/**
 * Keep a link only if it is a plain https URL. Accepts `https://x`, `<https://x>` and
 * `[text](https://x)`, because those are the three ways people write a link in a table cell.
 * Anything else, including `javascript:` and `http:`, gives an empty string.
 */
export function httpsLink(cell) {
  const text = cell.trim();
  const markdown = /^\[[^\]]*\]\((.*)\)$/.exec(text);
  const angle = /^<(.*)>$/.exec(text);
  const candidate = (markdown?.[1] ?? angle?.[1] ?? text).trim();
  return HTTPS_URL.test(candidate) ? candidate : '';
}

function cells(line) {
  let row = line.trim();
  if (row.startsWith('|')) row = row.slice(1);
  if (row.endsWith('|') && !row.endsWith('\\|')) row = row.slice(0, -1);
  return row.split(/(?<!\\)\|/).map((cell) => cell.replace(/\\\|/g, '|').trim());
}

/**
 * Read the adopters table between the two markers in ADOPTERS.md.
 *
 * Returns one object per data row: `{name, link, use, stage}`. A row with fewer cells is padded
 * and extra cells are dropped, so a malformed pull request shows a slightly wrong row instead
 * of breaking the site build. Rows whose name is empty are skipped. Missing markers are an
 * error: they mean the file was restructured and the site would silently show an empty list.
 */
export function readAdopters(markdown) {
  const start = markdown.indexOf(ADOPTERS_START);
  const end = markdown.indexOf(ADOPTERS_END);
  if (start === -1 || end === -1 || end < start) {
    throw new Error(
      `ADOPTERS.md must contain the table between "${ADOPTERS_START}" and "${ADOPTERS_END}".`,
    );
  }
  const lines = markdown
    .slice(start + ADOPTERS_START.length, end)
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.startsWith('|'));
  // The first table line is the header and the second the |---| separator.
  return lines.slice(2).flatMap((line) => {
    const [name = '', link = '', use = '', stage = ''] = cells(line);
    return name ? [{name, link: httpsLink(link), use, stage}] : [];
  });
}

/**
 * The security list form's action URL, or an empty string when the list is not set up.
 * A value that is neither empty nor a plain https URL stops the build: a typo here would
 * otherwise publish a form that sends readers' addresses somewhere unintended, or nowhere.
 */
export function securityListFormAction(value) {
  const url = (value ?? '').trim();
  if (url === '') return '';
  if (!HTTPS_URL.test(url)) {
    throw new Error(
      `securityListFormUrl must be empty or an https:// URL with no spaces or quotes, got ${JSON.stringify(url)}.`,
    );
  }
  return url;
}

/**
 * Read the source of every article under `dir`: flat files and `<slug>/index.md(x)` alike. The
 * blog plugin takes `.md` and `.mdx` files at any depth and leaves out names that start with an
 * underscore, so this does the same.
 */
export function readArticles(dir) {
  return readdirSync(dir, {withFileTypes: true}).flatMap((entry) => {
    if (entry.name.startsWith('_')) return [];
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return readArticles(path);
    return /\.mdx?$/.test(entry.name) ? [readFileSync(path, 'utf8')] : [];
  });
}

/**
 * True when at least one article source has no `draft: true` in its front matter. A production
 * build leaves drafts out, so with drafts only the page at /articles is an empty list.
 */
export function hasPublishedArticle(sources) {
  return sources.some((source) => {
    const frontMatter = /^---\r?\n([\s\S]*?)\r?\n---/.exec(source)?.[1] ?? '';
    return !/^draft:\s*true\s*$/m.test(frontMatter);
  });
}
