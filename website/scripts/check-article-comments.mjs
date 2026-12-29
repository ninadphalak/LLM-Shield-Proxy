import {readdirSync, readFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {GISCUS_ORIGIN, commentsEnabled} from '../src/components/ArticleComments/giscus.mjs';
import {articleSlug, hiddenArticles, publishingDay, readArticles} from './site-fields.mjs';

const websiteRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/** The `comments:` line of an article's front matter, as far as `comments: false` needs. */
function frontMatterComments({source}) {
  const head = /^\uFEFF?---\r?\n([\s\S]*?)\r?\n---/.exec(source)?.[1] ?? '';
  return /^comments:\s*["']?(\w+)/m.exec(head)?.[1];
}

/**
 * Compare a finished build with the articles. The comments must be on the page of every published
 * article that has not switched them off, and on no other page. No page may name an address at
 * giscus.app: the script is added only when the reader asks. Returns the problems.
 */
export function checkArticleComments(blogDir, buildDir, day) {
  const articles = readArticles(blogDir);
  const hidden = hiddenArticles(articles, day);
  const expected = new Set(
    articles
      .filter((article) => !hidden.includes(article) && commentsEnabled({comments: frontMatterComments(article)}))
      .map((article) => `articles/${articleSlug(article)}/index.html`),
  );
  const problems = [];
  const found = new Set();
  for (const name of readdirSync(buildDir, {recursive: true}).filter((file) => file.endsWith('.html'))) {
    const page = name.replaceAll('\\', '/');
    const html = readFileSync(join(buildDir, name), 'utf8');
    if (html.includes('data-article-comments')) found.add(page);
    if (html.includes(GISCUS_ORIGIN)) problems.push(`${page} names ${GISCUS_ORIGIN} before the reader asks`);
  }
  for (const page of expected) if (!found.has(page)) problems.push(`${page} has no comments section`);
  for (const page of found) if (!expected.has(page)) problems.push(`${page} must not have a comments section`);
  return problems;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const day = publishingDay(process.env.ARTICLES_AS_OF);
  const problems = checkArticleComments(join(websiteRoot, 'blog'), join(websiteRoot, 'build'), day);
  if (problems.length) {
    console.error(`Article comments check failed:\n${problems.map((problem) => `- ${problem}`).join('\n')}`);
    process.exit(1);
  }
  console.log('Article comments check passed.');
}
