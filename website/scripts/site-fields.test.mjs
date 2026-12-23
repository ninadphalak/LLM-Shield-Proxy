import assert from 'node:assert/strict';
import {mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {ADOPTERS_END, ADOPTERS_START, hasPublishedArticle, readAdopters, readArticles, securityListFormAction} from './site-fields.mjs';

const table = (...rows) =>
  [
    'Text before the list, with | a pipe.',
    ADOPTERS_START,
    '| Name | Link | How it is used | Stage |',
    '|---|---|---|---|',
    ...rows,
    ADOPTERS_END,
    '```',
    '| Example Org | https://example.org | Made up, outside the markers | testing |',
    '```',
  ].join('\n');

test('the real ADOPTERS.md has the markers the site reads', () => {
  const markdown = readFileSync(new URL('../../ADOPTERS.md', import.meta.url), 'utf8');
  assert.ok(Array.isArray(readAdopters(markdown)));
});

test('rows between the markers become entries; the example outside them does not', () => {
  assert.deepEqual(readAdopters(table()), []);
  assert.deepEqual(
    readAdopters(table('| A team in fintech |  | Behind LiteLLM, in front of OpenAI. | in production |')),
    [{name: 'A team in fintech', link: '', use: 'Behind LiteLLM, in front of OpenAI.', stage: 'in production'}],
  );
});

test('a link is kept only when it is a plain https URL', () => {
  const links = [
    'https://example.org/team',
    '<https://example.org/team>',
    '[Example](https://example.org/team)',
    'javascript:alert(1)',
    '[x](javascript:alert(1))',
    'http://example.org',
    'https://example.org/a b',
    'example.org',
  ].map((link) => readAdopters(table(`| N | ${link} | U | |`))[0].link);
  assert.deepEqual(links, [
    'https://example.org/team',
    'https://example.org/team',
    'https://example.org/team',
    '',
    '',
    '',
    '',
    '',
  ]);
});

test('a malformed row is padded or trimmed instead of breaking the build', () => {
  assert.deepEqual(readAdopters(table('| Only a name |', '| N | | U | testing | extra |', '|  | | no name | |')), [
    {name: 'Only a name', link: '', use: '', stage: ''},
    {name: 'N', link: '', use: 'U', stage: 'testing'},
  ]);
  assert.equal(readAdopters(table('| A \\| B | | uses a \\| pipe | |'))[0].name, 'A | B');
});

test('missing markers stop the build with the fix in the message', () => {
  assert.throws(() => readAdopters('| Name | Link |\n|---|---|\n| A | |'), /must contain the table between/);
});

test('the security form URL is empty or https, nothing else', () => {
  assert.equal(securityListFormAction(''), '');
  assert.equal(securityListFormAction('  '), '');
  assert.equal(securityListFormAction(undefined), '');
  assert.equal(
    securityListFormAction('https://buttondown.com/api/emails/embed-subscribe/example'),
    'https://buttondown.com/api/emails/embed-subscribe/example',
  );
  for (const bad of ['http://example.org/subscribe', 'javascript:alert(1)', 'https://example.org/a"b', 'buttondown.com/x']) {
    assert.throws(() => securityListFormAction(bad), /must be empty or an https:\/\/ URL/);
  }
});

test('drafts do not count as published articles', () => {
  const draft = '---\ntitle: A\ndraft: true\n---\n\nText.\n';
  const published = '---\ntitle: B\n---\n\nThis line says draft: true and is only text.\n';
  assert.equal(hasPublishedArticle([]), false);
  assert.equal(hasPublishedArticle([draft, draft.replace(/\n/g, '\r\n')]), false);
  assert.equal(hasPublishedArticle([draft, published]), true);
});

test('articles are found as flat files and as folders', () => {
  const dir = mkdtempSync(join(tmpdir(), 'articles-'));
  const put = (path, text) => {
    mkdirSync(join(dir, path, '..'), {recursive: true});
    writeFileSync(join(dir, path), text);
  };
  const draft = '---\ntitle: A\ndraft: true\n---\n';
  const published = '---\ntitle: B\n---\n';
  try {
    put('authors.yml', 'someone: {}');
    put('_notes.md', published);
    put('_partials/index.md', published);
    assert.deepEqual(readArticles(dir), []);
    put('flat.md', draft);
    put('in-a-folder/index.mdx', draft);
    put('in-a-folder/picture.png', '');
    assert.equal(readArticles(dir).length, 2);
    assert.equal(hasPublishedArticle(readArticles(dir)), false);
    for (const path of ['one/index.mdx', 'two/index.md', '2026/12/deep.md']) {
      put(path, published);
      assert.equal(hasPublishedArticle(readArticles(dir)), true, path);
      rmSync(join(dir, path));
    }
    assert.equal(hasPublishedArticle(readArticles(dir)), false);
  } finally {
    rmSync(dir, {recursive: true, force: true});
  }
});
