import assert from 'node:assert/strict';
import {mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {dirname, join, resolve} from 'node:path';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {commentsEnabled, giscusAttributes} from '../src/components/ArticleComments/giscus.mjs';
import {checkArticleComments} from './check-article-comments.mjs';

const websiteRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (path) => readFileSync(join(websiteRoot, path), 'utf8');

test('the script gets the ids of this repository and one thread per article', () => {
  const attributes = giscusAttributes('/articles/a', 'dark');
  assert.equal(attributes['data-repo'], 'ninadphalak/LLM-Shield-Proxy');
  assert.equal(attributes['data-repo-id'], 'R_kgDOTqvWiA');
  assert.equal(attributes['data-category'], 'Announcements');
  assert.equal(attributes['data-category-id'], 'DIC_kwDOTqvWiM4DCfvA');
  assert.equal(attributes['data-theme'], 'dark');
  assert.equal(attributes['data-term'], 'articles/a');
  assert.equal(giscusAttributes('/articles/a/', 'dark')['data-term'], 'articles/a');
});

test('only "comments: false" switches the comments off', () => {
  assert.equal(commentsEnabled({}), true);
  assert.equal(commentsEnabled({comments: true}), true);
  assert.equal(commentsEnabled({comments: false}), false);
  assert.equal(commentsEnabled({comments: 'False'}), false);
});

test('the comments are used in one place: at the end of a single article page', () => {
  const footer = read('src/theme/BlogPostItem/Footer/index.tsx');
  assert.match(footer, /\{isBlogPostPage && <ArticleComments key=\{metadata\.permalink\} \/>\}/);
  assert.equal(footer.split('<ArticleComments').length, 2);
});

test('the check of the built site finds a missing, a misplaced and an early-loading section', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'comments-'));
  t.after(() => rmSync(root, {recursive: true, force: true}));
  const write = (path, text) => {
    mkdirSync(dirname(join(root, path)), {recursive: true});
    writeFileSync(join(root, path), text);
  };
  const section = '<section data-article-comments="">';
  write('blog/2026-01-01-on.md', '---\ntitle: a\n---\n');
  write('blog/2026-01-02-off.md', '---\ncomments: false\n---\n');
  write('blog/2027-01-01-later.md', '---\ntitle: c\n---\n');
  write('build/articles/on/index.html', section);
  write('build/articles/off/index.html', '<p>');
  write('build/articles/index.html', '<p>');
  const check = () => checkArticleComments(join(root, 'blog'), join(root, 'build'), '2026-06-01');
  assert.deepEqual(check(), []);

  write('build/articles/on/index.html', '<p>');
  write('build/articles/off/index.html', section);
  write('build/articles/index.html', '<script src="https://giscus.app/client.js"></script>');
  assert.deepEqual(check().sort(), [
    'articles/index.html names https://giscus.app before the reader asks',
    'articles/off/index.html must not have a comments section',
    'articles/on/index.html has no comments section',
  ]);
});

test('only a press loads the comments: the page reads nothing from the address or from storage', () => {
  const source = read('src/components/ArticleComments/index.tsx');
  assert.doesNotMatch(source, /location\.search|URLSearchParams|sessionStorage|localStorage/);
  // The one place that turns the comments on is the button.
  assert.equal(source.match(/setShown\(true\)/g).length, 1);
  assert.match(source, /onClick=\{\(\) => setShown\(true\)\}/);
});
