import assert from 'node:assert/strict';
import {mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {
  ADOPTERS_END,
  ADOPTERS_START,
  articleDate,
  articleSlug,
  hiddenArticles,
  latestRelease,
  publishingDay,
  readAdopters,
  readArticles,
  securityListFormAction,
} from './site-fields.mjs';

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

const article = (file, ...lines) => ({file, source: `---\n${lines.join('\n')}\n---\n\nText.\n`});

test('an article is hidden until its date, and a draft on every date', () => {
  const articles = [
    article('2026-12-22-published.md', 'title: A', 'draft: false'),
    article('2027-01-05-first.md', 'date: 2027-01-05'),
    article('2027-01-12-second/index.mdx', 'title: C'),
    article('2026-12-01-old-draft.md', 'draft: true'),
    article('2027-01-05-new-draft.md', 'date: 2027-01-05', 'draft: true'),
  ];
  const published = (day) => {
    const hidden = hiddenArticles(articles, day);
    return articles.filter((one) => !hidden.includes(one)).map(({file}) => file);
  };
  const [before, first, second] = articles.map(({file}) => file);
  assert.deepEqual(published('2026-12-21'), []);
  assert.deepEqual(published('2027-01-04'), [before]);
  assert.deepEqual(published('2027-01-05'), [before, first]);
  assert.deepEqual(published('2027-01-11'), [before, first]);
  assert.deepEqual(published('2027-01-12'), [before, first, second]);
  assert.deepEqual(published('2030-01-01'), [before, first, second]);
});

test('a draft is read from the front matter only', () => {
  const day = '2027-01-01';
  const text = {file: '2026-12-01-a.md', source: '---\ntitle: B\n---\n\ndraft: true\n'};
  const windows = {file: '2026-12-01-a.md', source: '---\r\ntitle: A\r\ndraft: true\r\n---\r\n'};
  assert.deepEqual(hiddenArticles([text, windows], day), [windows]);
});

test('the draft flag is read as the site reads it', () => {
  const hidden = (value) => hiddenArticles([article('2026-12-01-a.md', `draft:${value}`)], '2027-01-01').length === 1;
  for (const value of [' true', ' True', ' TRUE', ' "true"', " 'True'", ' true # not yet', ' "true" # not yet']) {
    assert.equal(hidden(value), true, value);
  }
  for (const value of [' false', ' False', ' FALSE', ' "false"', ' false # published']) {
    assert.equal(hidden(value), false, value);
  }
});

test('an unclear draft flag stops the build, also before the day of the article', () => {
  for (const value of ['', ' yes', ' no', ' on', ' 1', ' 0', ' null', ' " true "', ' "true', ' true#x', ' "true #x"']) {
    assert.throws(
      () => hiddenArticles([article('2027-01-05-a.md', `draft:${value}`)], '2026-01-01'),
      /The article 2027-01-05-a\.md has "draft:/,
      value,
    );
  }
});

test('an unclear date stops the build', () => {
  assert.equal(articleDate(article('2027-01-05-a.md', 'date: "2027-01-05"')), '2027-01-05');
  assert.equal(articleDate(article('2027/2027-01-05-a/index.md', 'title: A')), '2027-01-05');
  for (const file of ['a.md', '2027-1-5-a.md', '2027-02-30-a.md', '2027/01/05/a.md', '2027-01-05-folder/other.md']) {
    assert.throws(() => hiddenArticles([article(file, 'draft: true')], '2026-01-01'), /must start with its date/, file);
  }
  for (const date of ['2027-01-06', '2027-01-05T09:00', 'tomorrow', '']) {
    assert.throws(() => articleDate(article('2027-01-05-a.md', `date: ${date}`)), /same date in both/, date);
  }
});

test('the day is today in UTC, or the day asked for', () => {
  assert.equal(publishingDay(undefined, new Date('2027-01-04T23:59:59Z')), '2027-01-04');
  assert.equal(publishingDay('', new Date('2027-01-05T00:00:00Z')), '2027-01-05');
  assert.equal(publishingDay('2027-01-12', new Date('2027-01-05T00:00:00Z')), '2027-01-12');
  for (const bad of ['tomorrow', '2027-13-01', '05-01-2027']) {
    assert.throws(() => publishingDay(bad), /must be a date/, bad);
  }
});

test('the address of an article comes from its slug, or from its name', () => {
  assert.equal(articleSlug(article('2027-01-05-a.md', 'slug: gdpr-map')), 'gdpr-map');
  assert.equal(articleSlug(article('2027-01-05-a.md', 'title: A')), 'a');
  assert.equal(articleSlug(article('2027-01-05-a/index.md', 'title: A')), 'a');
});

test('articles are found as flat files and as folders', () => {
  const dir = mkdtempSync(join(tmpdir(), 'articles-'));
  const put = (path) => {
    mkdirSync(join(dir, path, '..'), {recursive: true});
    writeFileSync(join(dir, path), path);
  };
  try {
    ['authors.yml', '_notes.md', '_partials/index.md', 'in-a-folder/picture.png'].forEach(put);
    assert.deepEqual(readArticles(dir), []);
    const found = ['2026/12/deep.md', 'flat.md', 'in-a-folder/index.mdx'];
    found.forEach(put);
    assert.deepEqual(
      readArticles(dir).sort((a, b) => (a.file < b.file ? -1 : 1)),
      found.map((file) => ({file, source: file})),
    );
  } finally {
    rmSync(dir, {recursive: true, force: true});
  }
});

const RELEASES = '- [1.15.0](1.15.0.md): STATUS\n  More text.\n- [1.14.0](1.14.0.md): minor release.\n';

for (const status of [
  'not released yet. Minor release.',
  'Not released yet, pending QA.',
  'NOT RELEASED',
  '**Not released yet.** Minor release.',
  'minor release, not\n  released yet.',
  'Not yet released.',
  'Unreleased.',
]) {
  test(`the latest release skips an entry that says ${JSON.stringify(status)}`, () => {
    assert.equal(latestRelease(RELEASES.replace('STATUS', status)), '1.14.0');
  });
}

test('the latest release is the first released entry', () => {
  assert.equal(latestRelease(RELEASES.replace('STATUS', 'minor release.')), '1.15.0');
  assert.throws(() => latestRelease('No list here.'), /no released version/);
});

test('the latest release does not depend on words in another entry', () => {
  const list = '- [1.15.0](1.15.0.md): minor release.\n- [1.14.0](1.14.0.md): connections were not released.\n';
  assert.equal(latestRelease(list), '1.15.0');
});

test('the latest release does not read the notes page, which may say "were not released"', () => {
  const dir = mkdtempSync(join(tmpdir(), 'releases-'));
  try {
    writeFileSync(join(dir, 'index.md'), RELEASES.replace('STATUS', 'minor release.'));
    writeFileSync(join(dir, '1.15.0.md'), 'Fixed: database connections were not released after a request failed.\n');
    assert.equal(latestRelease(readFileSync(join(dir, 'index.md'), 'utf8')), '1.15.0');
  } finally {
    rmSync(dir, {recursive: true, force: true});
  }
});

test('known limit, chosen: a released entry that says "were not released" about something else is skipped', () => {
  const status = 'patch release. Database connections were not released after a request failed.';
  assert.equal(latestRelease(RELEASES.replace('STATUS', status)), '1.14.0');
});

test('the release notes index gives 1.14.0 or a newer version', () => {
  // Not "exactly 1.14.0": the site build runs this test, so the next release would stop the site.
  const page = readFileSync(new URL('../docs/releases/index.md', import.meta.url), 'utf8');
  const [major, minor] = latestRelease(page).split('.').map(Number);
  assert.ok(major > 1 || (major === 1 && minor >= 14), latestRelease(page));
});

test('the footer and the article list link to the articles feed', () => {
  for (const file of ['../docusaurus.config.ts', '../src/theme/BlogPostItems/index.tsx']) {
    assert.match(readFileSync(new URL(file, import.meta.url), 'utf8'), /pathname:\/\/\/articles\/rss\.xml/, file);
  }
});
