import {existsSync, readdirSync, readFileSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {articleSlug, hiddenArticles, publishingDay, readArticles} from './site-fields.mjs';

const websiteRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/**
 * Compare a finished build with the articles: a hidden one (a draft, or dated after `day`) must not
 * appear in any page, feed, sitemap, search index or script, and every other one must have its page.
 * Returns the problems. It runs after each build, so an article that leaks stops the deploy.
 */
export function checkHiddenArticles(blogDir, buildDir, day) {
  const articles = readArticles(blogDir);
  const hidden = hiddenArticles(articles, day);
  const page = (article) => join(buildDir, 'articles', articleSlug(article), 'index.html');
  const problems = articles
    .filter((article) => !hidden.includes(article) && !existsSync(page(article)))
    .map(({file}) => `${file} should be published on ${day}, and the build has no page for it`);
  const files = readdirSync(buildDir, {recursive: true}).filter((name) => /\.(?:html|xml|json|js|txt)$/.test(name));
  for (const name of hidden.length ? files : []) {
    const text = readFileSync(join(buildDir, name), 'utf8');
    for (const article of hidden) {
      // The address must end there: `/articles/gdpr` is not a mention of `/articles/gdpr-map`.
      const at = text.split(`articles/${articleSlug(article)}`).slice(1);
      if (text.includes(article.file) || at.some((rest) => !/^[\w-]/.test(rest))) {
        problems.push(`${article.file} must stay hidden on ${day}, and ${name} mentions it`);
      }
    }
  }
  return problems;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const day = publishingDay(process.env.ARTICLES_AS_OF);
  const problems = checkHiddenArticles(join(websiteRoot, 'blog'), join(websiteRoot, 'build'), day);
  if (problems.length) {
    console.error(`Articles check failed:\n${problems.map((problem) => `- ${problem}`).join('\n')}`);
    process.exit(1);
  }
  console.log(`Articles check passed for ${day}.`);
}
