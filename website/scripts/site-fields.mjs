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

const NOT_RELEASED = /\bnot\s+(?:yet\s+)?released\b|\bunreleased\b/i;

/**
 * The newest released version in docs/releases/index.md. The list is newest first. An entry runs
 * from its version to the next list item, and is skipped when it says "not released", "not yet
 * released" or "unreleased" in any letter case. The version's own page is not read.
 *
 * Known limit, chosen: any such words in the entry count, so "connections were not released" in the
 * entry of a released version hides it. The home page then shows the version before it, which is
 * safer than showing one that nobody can install. No released entry stops the build.
 */
export function latestRelease(markdown) {
  for (const entry of markdown.split(/^- /m)) {
    const version = /^\[(\d+\.\d+\.\d+)\]\(/.exec(entry)?.[1];
    if (version && !NOT_RELEASED.test(entry)) return version;
  }
  throw new Error('docs/releases/index.md lists no released version, as in "- [1.13.0](1.13.0.md): minor release".');
}

const FRONT_MATTER = /^\uFEFF?---\r?\n([\s\S]*?)\r?\n---/;

function frontMatter({source}) {
  return FRONT_MATTER.exec(source)?.[1] ?? '';
}

/** One plain value of the front matter without its quotes, or undefined when it is not there. */
function field(article, name) {
  const value = new RegExp(`^${name}:(.*)$`, 'm').exec(frontMatter(article))?.[1];
  return value?.trim().replace(/^(["'])(.*)\1$/, '$2');
}

/**
 * The `draft` flag, read as the site's own front matter check reads it: `true` or `false` in any
 * letter case, with or without quotes, and possibly followed by a comment. No line means false.
 * Anything else stops the build.
 */
function isDraft(article) {
  const line = /^draft:(.*)$/m.exec(frontMatter(article))?.[1];
  if (line === undefined) return false;
  const flag = /^\s+(["']?)(true|false)\1(?:\s+#.*)?\s*$/i.exec(line)?.[2];
  if (!flag) {
    throw new Error(`The article ${article.file} has "draft:${line.trimEnd()}". Write "draft: true" or "draft: false".`);
  }
  return flag.toLowerCase() === 'true';
}

/** True for a day that exists, written as YYYY-MM-DD. */
function isDay(text) {
  const time = /^\d{4}-\d{2}-\d{2}$/.test(text) ? Date.parse(`${text}T00:00:00Z`) : NaN;
  return !Number.isNaN(time) && new Date(time).toISOString().startsWith(text);
}

/**
 * Read every article under `dir` as `{file, source}`: flat files and `<name>/index.md(x)` alike.
 * `file` is the path below `dir`, with forward slashes. The blog plugin takes `.md` and `.mdx`
 * files at any depth and leaves out names that start with an underscore, so this does the same.
 */
export function readArticles(dir, parent = '') {
  return readdirSync(join(dir, parent), {withFileTypes: true}).flatMap((entry) => {
    if (entry.name.startsWith('_')) return [];
    const file = parent ? `${parent}/${entry.name}` : entry.name;
    if (entry.isDirectory()) return readArticles(dir, file);
    return /\.mdx?$/.test(entry.name) ? [{file, source: readFileSync(join(dir, file), 'utf8')}] : [];
  });
}

/**
 * The day an article is published, as YYYY-MM-DD. It is the start of the file name, or of the
 * folder name for `<date>-<name>/index.md`. A `date:` in the front matter must say the same day.
 * Anything unclear stops the build, because a guess could publish an article early.
 */
export function articleDate(article) {
  const {file} = article;
  const day = /(?:^|\/)(\d{4}-\d{2}-\d{2})-[^/]+(?:\/index)?\.mdx?$/.exec(file)?.[1] ?? '';
  if (!isDay(day)) {
    throw new Error(`The name of the article ${file} must start with its date, as in 2027-01-05-my-article.md.`);
  }
  const written = field(article, 'date');
  if (written !== undefined && written !== day) {
    throw new Error(`The article ${file} has "date: ${written}" but its name says ${day}. Write the same date in both.`);
  }
  return day;
}

/** The last part of an article's address: its `slug`, or its name without the date. */
export function articleSlug(article) {
  const name = article.file.replace(/(?:\/index)?\.mdx?$/, '').replace(/^(?:.*\/)?\d{4}-\d{2}-\d{2}-/, '');
  return (field(article, 'slug') || name).replace(/^\//, '');
}

/**
 * The day a build publishes for: `value` when it is set, for a preview, and otherwise today in UTC.
 */
export function publishingDay(value, now = new Date()) {
  const day = (value ?? '').trim() || now.toISOString().slice(0, 10);
  if (!isDay(day)) {
    throw new Error(`ARTICLES_AS_OF must be a date such as 2027-01-05, got ${JSON.stringify(day)}.`);
  }
  return day;
}

/** The articles a production build for `day` leaves out: drafts, and those with a later date. */
export function hiddenArticles(articles, day) {
  // Both are read for every article, so that an unclear date or draft flag is an error now and not later.
  return articles.filter((article) => {
    const later = articleDate(article) > day;
    return isDraft(article) || later;
  });
}
