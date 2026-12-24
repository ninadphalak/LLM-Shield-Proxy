import assert from 'node:assert/strict';
import {mkdirSync, mkdtempSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {dirname, join} from 'node:path';
import test from 'node:test';
import {checkHiddenArticles} from './check-hidden-articles.mjs';

test('a hidden article in the build is a problem, and so is a published one without a page', () => {
  const dir = mkdtempSync(join(tmpdir(), 'build-'));
  const put = (path, text) => {
    mkdirSync(dirname(join(dir, path)), {recursive: true});
    writeFileSync(join(dir, path), text);
  };
  const problems = (day) => checkHiddenArticles(join(dir, 'blog'), join(dir, 'build'), day);
  try {
    put('blog/2027-01-05-first.md', '---\nslug: first\n---\n');
    put('blog/2027-01-12-second.md', '---\nslug: second\n---\n');
    put('build/articles/first/index.html', '<a href="/articles/first">First</a>');
    put('build/articles/second-look/index.html', '<a href="/articles/second-look">Another page</a>');
    assert.deepEqual(problems('2027-01-05'), []);
    assert.match(problems('2027-01-12')[0], /second\.md should be published on 2027-01-12/);
    assert.equal(problems('2027-01-04').length, 1);

    for (const leak of [
      'sitemap.xml',
      'articles/rss.xml',
      'articles/index.html',
      'search-index-1.json',
      'assets/js/main.js',
      'articles/second/index.html',
    ]) {
      put(`build/${leak}`, 'https://example.org/articles/second" more');
      assert.equal(problems('2027-01-05').length, 1, leak);
      rmSync(join(dir, 'build', leak));
    }
  } finally {
    rmSync(dir, {recursive: true, force: true});
  }
});
