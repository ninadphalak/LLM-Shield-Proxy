// `isDraft` in site-fields.mjs must give the answer the site gives. Each spelling here goes
// through both: the installed Docusaurus blog code, and `hiddenArticles`.

import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import test from 'node:test';
import {hiddenArticles} from './site-fields.mjs';

const require = createRequire(import.meta.url);

function installed(name) {
  try {
    require.resolve(name);
    return true;
  } catch (error) {
    if (error.code !== 'MODULE_NOT_FOUND') throw error;
    return false;
  }
}

const skip =
  installed('@docusaurus/utils') && installed('@docusaurus/plugin-content-blog')
    ? false
    : 'Docusaurus is not installed: run "npm ci" in website/ to compare with the site';

// What follows "draft:", and the expected answer: a draft, not a draft, or refused.
const spellings = [
  [' true', true],
  [' True', true],
  [' TRUE', true],
  [' TruE', true],
  [' tRUE', true],
  [' "true"', true],
  [" 'TruE'", true],
  [' true # not yet', true],
  [' "true" # not yet', true],
  [' TruE # not yet', true],
  [' false', false],
  [' False', false],
  [' FALSE', false],
  [' FALSe', false],
  [' "false"', false],
  [" 'FALSe'", false],
  [' false # published', false],
  [' yes', 'refused'],
  [' on', 'refused'],
  [' 1', 'refused'],
  [' 0', 'refused'],
  ['', 'refused'],
  [' " true "', 'refused'],
  [' true#x', 'refused'],
];

/** The steps of `parseBlogPostMarkdownFile` in the blog plugin, then its production draft check. */
async function siteAnswer(source) {
  const {DEFAULT_PARSE_FRONT_MATTER, isDraft, parseMarkdownFile} = require('@docusaurus/utils');
  const {validateBlogPostFrontMatter} = require('@docusaurus/plugin-content-blog/lib/frontMatter.js');
  const {frontMatter} = await parseMarkdownFile({
    filePath: '2026-12-01-a.md',
    fileContent: source,
    parseFrontMatter: DEFAULT_PARSE_FRONT_MATTER,
  });
  let valid;
  try {
    valid = validateBlogPostFrontMatter(frontMatter);
  } catch (error) {
    if (error.name !== 'ValidationError') throw error;
    return 'refused';
  }
  return isDraft({frontMatter: valid, env: 'production'});
}

function ourAnswer(source) {
  try {
    return hiddenArticles([{file: '2026-12-01-a.md', source}], '2027-01-01').length === 1;
  } catch (error) {
    assert.match(error.message, /has "draft:/);
    return 'refused';
  }
}

test('the draft flag is read exactly as the site reads it', {skip}, async () => {
  for (const [value, expected] of spellings) {
    const source = `---\ndraft:${value}\n---\n\nText.\n`;
    assert.equal(await siteAnswer(source), expected, `the site, for "draft:${value}"`);
    assert.equal(ourAnswer(source), expected, `site-fields, for "draft:${value}"`);
  }
});
