import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';
import ts from 'typescript';

// The site has no component test runner. The wall's grouping is plain code, so it is compiled and run
// here with everything it imports from the site replaced by a stand-in.
const read = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), 'utf8');
const load = (path, imports) => {
  const {outputText} = ts.transpileModule(read(path), {
    compilerOptions: {module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX},
  });
  const module = {exports: {}};
  vm.runInThisContext(`(function (module, exports, require) {${outputText}\n})`)(module, module.exports, imports);
  return module.exports;
};
const submitted = JSON.parse(read('data/submitted-rows.json'));
const data = load('data/results-wall.ts', () => submitted);
const stand = new Proxy(function () {}, {get: (_, key) => (key === '__esModule' ? true : stand), apply: () => stand});
const wall = load('components/ResultsWall/index.tsx', (name) => (name.endsWith('data/results-wall') ? data : stand));

const runIds = wall.assignIds(data.ROWS);
const {proxies, controls} = wall.groupRuns(data.ROWS, runIds);
const current = new Set([
  ...runIds.values(),
  ...proxies.flatMap((proxy) => [proxy.id, ...proxy.configs.map((config) => config.id)]),
  ...controls.map((config) => config.id),
]);

// Card and run ids that have been on the published wall. Links to them are out there: never remove one.
// The ids that only a submitted row makes are left out, so that an issue its author edits still builds.
const PUBLISHED = `
proxy-llm-shield-proxy
card-llm-shield-proxy-response-scan-on
llm-shield-proxy-ours-1-6-6-response-scan-on
llm-shield-proxy-ours-1-6-0-response-scan-on
card-llm-shield-proxy-default-settings
llm-shield-proxy-ours-1-6-6-default-settings
llm-shield-proxy-ours-1-6-0-default-settings
proxy-llm-guard
card-llm-guard-whole-response-buffered
llm-guard-0-3-16-whole-response-buffered
card-llm-guard-scanned-per-chunk
llm-guard-0-3-16-scanned-per-chunk
proxy-guardrails-ai
card-guardrails-ai-sentence-retention
guardrails-ai-0-10-2-sentence-retention
proxy-litellm
card-litellm-presidio-pre-call-guardrail-with-output-parse-pii
card-litellm-presidio
litellm-1-99-with-presidio
proxy-nemo-guardrails
card-nemo-guardrails-presidio-backed-output-detection-rail
card-nemo-guardrails
nemo-guardrails-0-24-0
proxy-portkey
card-portkey
portkey-oss-gateway
`.trim().split('\n');

test('every id the wall has published still leads to a card or a run', () => {
  const lost = PUBLISHED.filter((id) => !current.has(id) && !current.has(wall.RENAMED_IDS[id]));
  assert.deepEqual(lost, [], 'add the old id to RENAMED_IDS in src/components/ResultsWall/index.tsx');
});

test('an old id stands for one that exists', () => {
  for (const [old, now] of Object.entries(wall.RENAMED_IDS)) {
    assert.ok(current.has(now), `${old} points at ${now}, which is not on the wall`);
  }
});

test('a run that did not use the tool\'s own feature is never shown as leaked', () => {
  const row = {sentN: 6, leakWholeN: 1, leakSplitN: 0.1, requestRedaction: 'off'};
  for (const responseRedaction of ['off', 'not-its-own']) {
    assert.deepEqual({...data.checkStates({...row, responseRedaction})}, {
      request: 'off', whole: responseRedaction, split: responseRedaction,
    });
  }
  for (const own of data.MEASURED_ROWS.filter(({version}) => /default settings|on the request only/.test(version))) {
    assert.equal(data.checkStates(own).whole, 'off', own.version);
  }
  // A tool whose own reply scan was on is still held to it.
  const portkey = data.MEASURED_ROWS.find(({version}) => version.startsWith('1.15.2, the patterns'));
  assert.deepEqual({...data.checkStates(portkey)}, {request: 'fail', whole: 'fail', split: 'fail'});
});
