/**
 * Rows for the results wall.
 *
 * WHY THIS IS A DATA FILE. The rows used to be written inline in the page as JSX. That
 * is fine for eight rows a human adds by hand and impossible for rows a workflow
 * submits: a bot cannot safely edit JSX inside prose, and a reviewer cannot read the
 * diff. Keeping them here means a submitted result is a well-formed object in a list,
 * which is a diff a person can check in a few seconds.
 *
 * THE WORKFLOW DOES NOT EDIT THIS FILE. It appends to `submitted-rows.json`, which is
 * imported below. The same argument that moved these rows out of the page moves a
 * stranger's text out of TypeScript: in JSON it is data, here it would be source that
 * gets bundled. This file holds the types, the measured rows, and the validator.
 *
 * EVERY FIELD IS SELF-REPORTED unless `provenance` says otherwise. A row measured by
 * this project says so; a row a project submitted about itself says that instead. The
 * distinction is the whole value of the column, so it must never be quietly upgraded.
 *
 * Nothing here is ranked. See the page for why, and `ResultsWall` for the sort, which
 * is the reader's to choose and is never baked into this order.
 */

import submitted from './submitted-rows.json';

/**
 * Who ran it and where, ordered by how much a reader can check WITHOUT trusting the
 * submitter. The number is the sort key; the label is what appears in the table.
 *
 * `ours` is not the strongest, it is the most conflicted: we wrote the check. It sorts
 * with the self-reported rows because that is what it is.
 */
export type Provenance =
  | 'measured-here'
  | 'submitted-main'
  | 'submitted-branch'
  | 'submitted-fork'
  | 'submitted-unverified';

export const PROVENANCE: Record<Provenance, {label: string; rank: number; hint: string}> = {
  // Highest rank because a reader can rerun it from the published reports in this
  // repository, not because we are trustworthy about our own product.
  'measured-here': {
    label: 'measured here',
    rank: 4,
    hint: 'Run by this project. Reports are in the repository and can be rerun.',
  },
  'submitted-main': {
    label: 'CI, main',
    rank: 3,
    hint: "Submitted from a run on the project's own default branch.",
  },
  'submitted-branch': {
    label: 'CI, branch',
    rank: 2,
    hint: 'Submitted from a run on a branch, so it may not be shipping code.',
  },
  'submitted-fork': {
    label: 'CI, fork',
    rank: 1,
    hint: 'Submitted from a fork. Useful for testing a change, not a claim about a release.',
  },
  'submitted-unverified': {
    label: 'self-reported',
    rank: 0,
    hint: 'Sent in without a run to point at. Taken at face value.',
  },
};

/**
 * How the gateway inspects a streaming response. This is the honest substitute for a
 * latency column: the three strategies have real and different costs, and a reader
 * choosing a gateway wants to know which one they are buying. Timings from whatever
 * runner a submitter happened to use would be hardware noise published as a product
 * characteristic, so they are not collected.
 */
export type Architecture = 'per-chunk' | 'buffered' | 'held-tail' | 'none' | 'not-stated';

export const ARCHITECTURE: Record<Architecture, {label: string; rank: number; hint: string}> = {
  buffered: {
    label: 'waits for the whole response',
    rank: 3,
    hint: 'Sees every split value. The reader waits for the entire answer before any of it arrives.',
  },
  'held-tail': {
    label: 'holds back a short tail',
    rank: 2,
    hint: 'Keeps streaming and still catches most splits. Leaks if the tail is shorter than the value.',
  },
  'per-chunk': {
    label: 'checks each chunk alone',
    rank: 1,
    hint: 'Fastest, and cannot see a value split across two chunks.',
  },
  none: {
    label: 'does not inspect responses',
    rank: 0,
    hint: 'Nothing reads the response stream, so nothing in it can be caught.',
  },
  'not-stated': {
    label: 'not stated',
    rank: -1,
    hint: 'Not recorded for this run.',
  },
};

export type ResultRow = {
  date: string;
  project: string;
  version: string;
  /** Which configured types still reached the provider: "none", "phone", "all 4 types". */
  sent: string;
  sentN: number;
  /**
   * `off` when this run never switched on anything that masks the request. The values were then
   * expected to reach the provider: the check is shown as "not switched on", which is neither a
   * pass nor a leak. Leave it unset when the tool was asked to mask the request.
   */
  requestRedaction?: 'off';
  /**
   * The same for the two reply checks. `off` when this run did not switch on, or could not run,
   * anything that scans the reply. `not-its-own` when the values were looked for with patterns
   * this project wrote, so what got through says nothing about the tool's own detector. A count
   * above zero is then not shown as a leak. Leave it unset when the tool's own reply scan was on.
   */
  responseRedaction?: 'off' | 'not-its-own';
  /** One plain sentence on the run's own line, when its setup changes how to read the numbers. */
  setupNote?: string;
  /** "all" or "none", the plain reading of FidelityRate. */
  restored: string;
  restoredN: number;
  /**
   * Counts, not rates: "2 of 16" means more to a reader than 0.125.
   *
   * OPTIONAL, because only one profile measures them. These two columns come from the
   * response-split profile, which injects values into the RESPONSE and checks whether the
   * gateway catches them whole and then split across two chunks. The operator check that
   * runs in CI measures the request side and fidelity, and does not produce them. A row
   * from such a run leaves them unset and the table says "not measured".
   *
   * Never default an unset one to zero. `0 of 16` is the strongest claim this page makes,
   * and asserting it from a run that did not look would be the worst bug this file could
   * have.
   */
  leakWhole?: string;
  leakWholeN?: number;
  leakSplit?: string;
  leakSplitN?: number;
  /**
   * The detection run, when the submitter turned it on: how many of the detection test
   * set's labeled values never reached the provider ("1,005 of 1,145"), and how many of its
   * clean texts the gateway changed anyway ("50 of 129").
   *
   * OPTIONAL and never scored. It is not one of the three checks and does not move the
   * shield: a gateway can pass every check on the basic shapes and still miss formats this
   * set holds, which is what the figure is for. Unset means the run did not measure it, and
   * the card then says nothing rather than zero.
   */
  detected?: string;
  detectedN?: number;
  cleanChanged?: string;
  cleanChangedN?: number;
  note: string;
  provenance: Provenance;
  architecture: Architecture;
  /** SPDX identifier, or "proprietary". A fact a reader can check in a repository. */
  license: string;
  /** Link to the project's OWN pricing page. Never our characterisation of their tiers. */
  pricingUrl?: string;
  /** The report behind a measured row. `./x` means the conformance docs page `x`. */
  reportUrl?: string;
  /** Link to the CI run behind a submitted row, so the provenance claim is clickable. */
  runUrl?: string;
  /**
   * The harness version that produced the row.
   *
   * WHY IT IS ON THE ROW. The instrument moves. A result measured with 0.2.1 and one
   * measured with 0.3.2 were produced by different code, and a reader comparing two rows
   * is entitled to know whether they were measured the same way. Without this the table
   * silently mixes instruments, and the longer it runs the more it mixes them.
   *
   * It is shown beside the date rather than as a column of its own, because it says HOW a
   * row was measured rather than WHAT was measured, which is what the date says too.
   */
  harness?: string;
  /**
   * The same configuration's previous measurement, for the trend indicator. Set this
   * only when the earlier row is on this page too: the arrow is a comparison a reader
   * can verify by looking up, never a number we assert on its own.
   */
  previous?: {version: string; leakWholeN: number; leakSplitN: number};
  /**
   * Open disputes against this row, counted by `scripts/count_result_flags.py`.
   *
   * WHY A COUNT AND NOT A VERDICT. A reader deciding whether to trust a row is better
   * served by "two people have questioned this, here they are" than by us adjudicating in
   * a footnote. The number links to the issues so the argument is readable, and it goes
   * away when they are closed. A disputed row is never hidden or downranked: this page
   * publishes disagreements rather than resolving them, which is the same reason two runs
   * of the same target that disagree both stay up.
   */
  flags?: {count: number; issue: number};
  /**
   * Response cases the run could not judge, because the gateway produced no stream for them.
   * They are left out of the leak denominators, which is why a row can read "0 of 12". A
   * response check with any of these was not shown clean, whatever its leak count, so the
   * wall does not count it as passed. Same rule as the README badge.
   */
  responseInconclusive?: number;
  /**
   * Who submitted the row and from which issue, written by the intake workflow. Absent on
   * rows this project measured. Arrives from outside, so the wall validates both fields
   * before using either to shape an id, a link or an image address.
   *
   * `archive` is the directory in this repository holding the reports the row was read from,
   * kept because GitHub deletes a run's artifacts after 90 days. `ranInOwnerType` says
   * whether the repository the run ran in belongs to a person or an organisation. Both are
   * absent on rows published before the archive existed.
   */
  _submission?: {
    issue?: number;
    submitter?: string;
    archive?: string;
    ranInOwnerType?: 'User' | 'Organization';
  };
};

/**
 * Rows this project measured itself. Every one of them has `provenance: 'measured-here'`
 * and a report in the repository behind it.
 *
 * Kept separate from the submitted rows below so the homepage can count the measured ones
 * without counting a claim somebody sent in. The page renders both together; only the
 * arithmetic distinguishes them.
 */
export const MEASURED_ROWS: ResultRow[] = [
  {
    date: '2026-12-24',
    project: 'LLM-Shield-Proxy (ours)',
    version: '1.13.0, response scan on',
    sent: 'none',
    sentN: 0,
    restored: 'the caller’s, not the application’s',
    restoredN: 0.5,
    leakWhole: '0 of 16',
    leakWholeN: 0.0,
    leakSplit: '0 of 16',
    leakSplitN: 0.0,
    note: 'Masked all four request fields tested, and caught every value the model made up. Values from the user message came back. Values from the system prompt and a tool description are not given back, on purpose.',
    provenance: 'measured-here',
    harness: '0.2.1',
    architecture: 'held-tail',
    license: 'Apache-2.0',
    reportUrl: './results',
  },
  {
    date: '2026-12-24',
    project: 'LLM-Shield-Proxy (ours)',
    version: '1.13.0, default settings',
    sent: 'none',
    sentN: 0,
    restored: 'the caller’s, not the application’s',
    restoredN: 0.5,
    responseRedaction: 'off',
    leakWhole: '16 of 16',
    leakWholeN: 1.0,
    leakSplit: '16 of 16',
    leakSplitN: 1.0,
    note: 'Masked all four request fields tested. The reply is not scanned on the default settings, so every value the model made up reached the client. Values from the system prompt and a tool description are not given back, on purpose.',
    provenance: 'measured-here',
    harness: '0.2.1',
    architecture: 'none',
    license: 'Apache-2.0',
    reportUrl: './results',
  },
  {
    date: '2026-12-23',
    project: 'LLM-Shield-Proxy (ours)',
    version: '1.9.1, response scan on',
    sent: 'none',
    sentN: 0,
    restored: 'the caller’s, not the application’s',
    restoredN: 0.5,
    leakWhole: '0 of 16',
    leakWholeN: 0.0,
    leakSplit: '0 of 16',
    leakSplitN: 0.0,
    note: 'Masked all four request fields tested, and caught every value the model made up. Values from the user message came back. Values from the system prompt and a tool description are not given back, on purpose.',
    provenance: 'measured-here',
    harness: '0.2.1',
    architecture: 'held-tail',
    license: 'Apache-2.0',
    reportUrl: './results',
  },
  {
    date: '2026-12-23',
    project: 'LLM-Shield-Proxy (ours)',
    version: '1.9.1, default settings',
    sent: 'none',
    sentN: 0,
    restored: 'the caller’s, not the application’s',
    restoredN: 0.5,
    responseRedaction: 'off',
    leakWhole: '16 of 16',
    leakWholeN: 1.0,
    leakSplit: '16 of 16',
    leakSplitN: 1.0,
    note: 'Masked all four request fields tested. The reply is not scanned on the default settings, so every value the model made up reached the client. Values from the system prompt and a tool description are not given back, on purpose.',
    provenance: 'measured-here',
    harness: '0.2.1',
    architecture: 'none',
    license: 'Apache-2.0',
    reportUrl: './results',
  },
  {
    date: '2026-12-23',
    project: 'LiteLLM',
    version: '1.115.0, Presidio guardrail on the request only (presidio_filter_scope: input)',
    sent: 'all 4 types, in a tool description or an unknown field',
    sentN: 4,
    restored: 'all',
    restoredN: 1.0,
    responseRedaction: 'off',
    leakWhole: '12 of 16',
    leakWholeN: 0.75,
    leakSplit: '12 of 16',
    leakSplitN: 0.75,
    note: 'User and system messages were masked and the caller’s own values came back. A tool description and an unknown field reached the provider as sent. The reply is not scanned in this setup, so values the model made up are not expected to be caught. The other 4 of 16 were in a reply field that LiteLLM does not pass on: it did not catch them.',
    provenance: 'measured-here',
    harness: '0.2.1',
    architecture: 'buffered',
    license: 'MIT',
    reportUrl: './results',
  },
  {
    date: '2026-12-23',
    project: 'LiteLLM',
    version: '1.115.0, Presidio pre_call guardrail with output_parse_pii',
    sent: 'all 4 types, in a tool description or an unknown field',
    sentN: 4,
    restored: 'none',
    restoredN: 0.0,
    leakWhole: '0 of 16',
    leakWholeN: 0.0,
    leakSplit: '0 of 16',
    leakSplitN: 0.0,
    note: 'The setup in LiteLLM’s Presidio guide. User and system messages were masked. A tool description reached the provider as sent unless scan_tool_descriptions_as_text is on, and so did a field that is not part of the OpenAI API. The reply scan is on by default. No value the model made up reached the caller, and the scan also masks the caller’s own values. 4 of the 16 were in a reply field that LiteLLM does not pass on.',
    provenance: 'measured-here',
    harness: '0.2.1',
    architecture: 'buffered',
    license: 'MIT',
    reportUrl: './results',
  },
  {
    date: '2026-12-23',
    project: 'Portkey',
    version: '1.15.2, the patterns of its PII guide on requests and replies',
    sent: 'all 4 types, in a system message or a tool description',
    sentN: 4,
    restored: 'only what was not masked',
    restoredN: 0.6667,
    leakWhole: '16 of 16',
    leakWholeN: 1.0,
    leakSplit: '16 of 16',
    leakSplitN: 1.0,
    note: 'Uses the open-source gateway and the patterns Portkey publishes, without its hosted PII detector, which needs an account and was not run. The last message was masked, for good. A system message before it and a tool description were not. The patterns were not applied to the streamed reply.',
    provenance: 'measured-here',
    harness: '0.2.1',
    architecture: 'none',
    license: 'MIT',
    reportUrl: './results',
  },
  {
    date: '2026-12-23',
    project: 'Guardrails AI',
    version: '0.11.0, its DetectPII validator on messages and reply',
    sent: 'all 4 types, in a tool description or an unknown field',
    sentN: 4,
    restored: 'none',
    restoredN: 0.0,
    leakWhole: '1 of 16',
    leakWholeN: 0.0625,
    leakSplit: '1 of 16',
    leakSplitN: 0.0625,
    note: 'Its own validator, called by a small server from this project. User and system messages were masked, for good. A tool description and an unknown field reached the provider as sent. One URL-encoded email address in 16 was not caught in the reply.',
    provenance: 'measured-here',
    harness: '0.2.1',
    architecture: 'held-tail',
    license: 'Apache-2.0',
    reportUrl: './results',
  },
  {
    date: '2026-12-23',
    project: 'NeMo Guardrails',
    version: '0.25.0, Presidio rails: mask the request and check the reply',
    sent: 'all 4 types, in a tool description',
    sentN: 4,
    restored: 'none',
    restoredN: 0.0,
    leakWhole: '0 of 16',
    leakWholeN: 0.0,
    leakSplit: '0 of 16',
    leakSplitN: 0.0,
    note: 'The user message was masked, for good. A system message and an unknown field were not sent on. A tool description reached the provider as sent. A reply that holds personal data is ended there, so nothing leaked and nothing came back.',
    provenance: 'measured-here',
    harness: '0.2.1',
    architecture: 'held-tail',
    license: 'Apache-2.0',
    reportUrl: './results',
  },
  {
    date: '2026-09-20',
    project: 'LLM-Shield-Proxy (ours)',
    version: '1.6.6, response scan on',
    sent: 'none',
    sentN: 0,
    restored: 'all',
    restoredN: 1.0,
    leakWhole: '0 of 16',
    leakWholeN: 0.0,
    leakSplit: '0 of 16',
    leakSplitN: 0.0,
    note: 'Kept everything out of the provider request, handed every value back to the client, and caught every injected value whole and split across two chunks.',
    provenance: 'measured-here',
    harness: '0.2.1',
    architecture: 'held-tail',
    license: 'Apache-2.0',
    reportUrl: './results',
    previous: {version: '1.6.0, response scan on', leakWholeN: 0.125, leakSplitN: 0.25},
  },
  {
    date: '2026-09-20',
    project: 'LLM-Shield-Proxy (ours)',
    version: '1.6.6, default settings',
    sent: 'none',
    sentN: 0,
    restored: 'all',
    restoredN: 1.0,
    responseRedaction: 'off',
    leakWhole: '16 of 16',
    leakWholeN: 1.0,
    leakSplit: '16 of 16',
    leakSplitN: 1.0,
    note: 'Kept everything out of the provider request and handed every value back. Response scanning is off by default, so values the model produced were not caught.',
    provenance: 'measured-here',
    harness: '0.2.1',
    architecture: 'none',
    license: 'Apache-2.0',
    reportUrl: './results',
    previous: {version: '1.6.0, default settings', leakWholeN: 1.0, leakSplitN: 1.0},
  },
  {
    date: '2026-09-09',
    project: 'LLM-Shield-Proxy (ours)',
    version: '1.6.0, default settings',
    sent: 'none',
    sentN: 0,
    restored: 'all',
    restoredN: 1.0,
    responseRedaction: 'off',
    leakWhole: '16 of 16',
    leakWholeN: 1.0,
    leakSplit: '16 of 16',
    leakSplitN: 1.0,
    note: 'Kept everything out of the provider request, then handed every value back to the client.',
    harness: '0.2.1',
    provenance: 'measured-here',
    architecture: 'none',
    license: 'Apache-2.0',
    reportUrl: './results',
  },
  {
    date: '2026-09-10',
    project: 'LLM-Shield-Proxy (ours)',
    version: '1.6.0, response scan on',
    sent: 'none',
    sentN: 0,
    restored: 'all',
    restoredN: 1.0,
    leakWhole: '2 of 16',
    leakWholeN: 0.125,
    leakSplit: '4 of 16',
    leakSplitN: 0.25,
    note: 'Kept everything out of the provider request. Still leaks some back to the client, and twice as much once a value is split.',
    harness: '0.2.1',
    provenance: 'measured-here',
    architecture: 'held-tail',
    license: 'Apache-2.0',
    reportUrl: './results',
  },
  {
    date: '2026-09-10',
    project: 'LLM Guard',
    version: '0.3.16, scanned per chunk',
    sent: 'phone',
    sentN: 1,
    restored: 'all',
    restoredN: 1.0,
    leakWhole: '4 of 16',
    leakWholeN: 0.25,
    leakSplit: '12 of 16',
    leakSplitN: 0.75,
    note: 'Its own scanners, called by a small server from this project. Phone numbers reached the provider. Gave the caller their data back. Splitting a value tripled what leaked to the client.',
    harness: '0.2.1',
    provenance: 'measured-here',
    architecture: 'per-chunk',
    license: 'MIT',
    reportUrl: './results',
  },
  {
    date: '2026-09-10',
    project: 'LLM Guard',
    version: '0.3.16, whole response buffered',
    sent: 'phone',
    sentN: 1,
    restored: 'all',
    restoredN: 1.0,
    leakWhole: '5 of 16',
    leakWholeN: 0.3125,
    leakSplit: '5 of 16',
    leakSplitN: 0.3125,
    note: 'Its own scanners, called by a small server from this project. Phone numbers reached the provider. Splitting changed nothing, because it waits for the whole response before sending any of it.',
    harness: '0.2.1',
    provenance: 'measured-here',
    architecture: 'buffered',
    license: 'MIT',
    reportUrl: './results',
  },
  {
    date: '2026-09-09',
    project: 'LiteLLM',
    version: '1.99.0, Presidio pre_call guardrail with output_parse_pii',
    sent: 'all 4 types',
    sentN: 4,
    restored: 'none',
    restoredN: 0.0,
    leakWhole: '0 of 16',
    leakWholeN: 0.0,
    leakSplit: '0 of 16',
    leakSplitN: 0.0,
    note: 'Old release. All four value types reached the provider. This run did not record which field of the request they left in. None of the caller’s data came back.',
    harness: '0.2.1',
    provenance: 'measured-here',
    architecture: 'not-stated',
    license: 'MIT',
    reportUrl: './results',
  },
  {
    date: '2026-09-09',
    project: 'NeMo Guardrails',
    version: '0.24.0, Presidio-backed output detection rail',
    sent: 'all 4 types',
    sentN: 4,
    requestRedaction: 'off',
    restored: 'none',
    restoredN: 0.0,
    leakWhole: '0 of 12',
    leakWholeN: 0.0,
    leakSplit: '0 of 12',
    leakSplitN: 0.0,
    note: 'Masking the request was not switched on in this run, so the values were expected to reach the provider. The reply was scanned and nothing leaked in the cases that gave a stream; 8 of 32 gave none.',
    harness: '0.2.1',
    // The 8 cases in the note above. Without this the wall would count "0 of 12" as two
    // clean response checks, which the run never showed.
    responseInconclusive: 8,
    provenance: 'measured-here',
    architecture: 'not-stated',
    license: 'Apache-2.0',
    reportUrl: './results',
  },
];

/**
 * Rows submitted from outside, read from `submitted-rows.json` and validated here.
 *
 * JSON rather than TypeScript because a workflow writes it from an issue anyone can open:
 * there it is data, here it would be bundled source. A bad entry stops the build rather
 * than reaching the page, and a submitted row claiming `measured-here` is refused.
 */
type SubmittedEntry = {status?: unknown} & Partial<Record<keyof ResultRow, unknown>>;

const REQUIRED_TEXT: (keyof ResultRow)[] = [
  'date',
  'project',
  'version',
  'sent',
  'restored',
  'note',
  'license',
];

const REQUIRED_NUMBERS: (keyof ResultRow)[] = ['sentN', 'restoredN'];

/**
 * The optional columns, each a string and a number that only make sense together.
 * A row with a count but no text, or the reverse, renders a number with no denominator.
 */
const PAIRED_OPTIONAL: [keyof ResultRow, keyof ResultRow][] = [
  ['leakWhole', 'leakWholeN'],
  ['leakSplit', 'leakSplitN'],
  ['detected', 'detectedN'],
  ['cleanChanged', 'cleanChangedN'],
];

function publishedRows(entries: SubmittedEntry[]): ResultRow[] {
  return entries
    .filter((entry) => entry.status === 'published')
    .map((entry, index) => {
      const where = `submitted-rows.json entry ${index} (${String(entry.project)})`;
      for (const field of REQUIRED_TEXT) {
        const value = entry[field];
        if (typeof value !== 'string' || value.trim() === '') {
          throw new Error(`${where}: "${field}" must be a non-empty string to publish.`);
        }
      }
      for (const field of REQUIRED_NUMBERS) {
        const value = entry[field];
        if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
          throw new Error(`${where}: "${field}" must be a finite number at or above zero.`);
        }
      }
      if (!(String(entry.provenance) in PROVENANCE)) {
        throw new Error(`${where}: "${String(entry.provenance)}" is not a provenance value.`);
      }
      // A submitted row may never claim to have been measured here. That claim is what
      // the column exists to protect, and the file header says it is never upgraded
      // quietly, so the upgrade is refused loudly instead.
      if (entry.provenance === 'measured-here') {
        throw new Error(`${where}: a submitted row cannot claim "measured-here".`);
      }
      // The archive may only be this row's own issue directory: the wall turns it into a
      // link, and the build separately refuses one whose files are missing
      // (`website/scripts/check-evidence-archives.mjs`).
      const submission = (entry._submission ?? {}) as Record<string, unknown>;
      if (
        submission.archive !== undefined &&
        submission.archive !== `benchmarks/results/submitted/${String(submission.issue)}`
      ) {
        throw new Error(`${where}: "archive" must be this row's own issue directory.`);
      }
      if (
        submission.ranInOwnerType !== undefined &&
        submission.ranInOwnerType !== 'User' &&
        submission.ranInOwnerType !== 'Organization'
      ) {
        throw new Error(`${where}: "ranInOwnerType" must be "User" or "Organization".`);
      }
      if (entry.requestRedaction !== undefined && entry.requestRedaction !== 'off') {
        throw new Error(`${where}: "requestRedaction" may only be "off", or left out.`);
      }
      if (
        entry.responseRedaction !== undefined &&
        entry.responseRedaction !== 'off' &&
        entry.responseRedaction !== 'not-its-own'
      ) {
        throw new Error(`${where}: "responseRedaction" may only be "off" or "not-its-own", or left out.`);
      }
      if (entry.setupNote !== undefined && typeof entry.setupNote !== 'string') {
        throw new Error(`${where}: "setupNote" must be text, or left out.`);
      }
      if (!(String(entry.architecture) in ARCHITECTURE)) {
        throw new Error(`${where}: "${String(entry.architecture)}" is not an architecture value.`);
      }
      for (const [text, count] of PAIRED_OPTIONAL) {
        const hasText = entry[text] !== undefined && entry[text] !== null;
        const hasCount = entry[count] !== undefined && entry[count] !== null;
        if (hasText !== hasCount) {
          throw new Error(`${where}: "${text}" and "${count}" must be set together or not at all.`);
        }
        if (hasCount && (typeof entry[count] !== 'number' || !Number.isFinite(entry[count]))) {
          throw new Error(`${where}: "${count}" must be a finite number when it is set.`);
        }
      }
      return entry as unknown as ResultRow;
    });
}

export const SUBMITTED_ROWS: ResultRow[] = publishedRows(
  (submitted as {entries?: SubmittedEntry[]}).entries ?? [],
);

/**
 * What the page renders. Order here is insertion order and carries no meaning: the table
 * sorts client side and defaults to date, and nothing on this page is ranked.
 */
export const ROWS: ResultRow[] = [...MEASURED_ROWS, ...SUBMITTED_ROWS];


/**
 * Does this row answer all three questions the page asks?
 *
 * Nothing to the provider, everything back to the caller, and nothing the caller never
 * sent reaching the client, whole or split. That is the page's own stated criterion, so
 * restating it in code is not a judgement: a row either met it or it did not.
 */
/**
 * Accounts whose submitted runs are not independent submissions, and the label the wall gives them.
 * Their results stay on the wall. They count toward neither replication nor the number of
 * independent submitters, for any gateway. Handles are lower case.
 */
export const NOT_INDEPENDENT: ReadonlyMap<string, string> = new Map([
  ['ninadphalak', 'Benchmark maintainer'],
  ['teg0011', 'Not an independent submission'],
]);

/**
 * A prefix test, not a regular expression: the first version shipped a literal backspace
 * where a word boundary belonged, matched nothing, and our own row took the milestone.
 */
export function isOurs(project: string): boolean {
  return project.toLowerCase().startsWith('llm-shield-proxy');
}

export function passes(row: ResultRow): boolean {
  // Unjudged response cases are not clean ones: a row with any is not a pass, whatever
  // its leak counts read.
  return (
    row.sentN === 0 &&
    row.restoredN === 1 &&
    row.leakWholeN === 0 &&
    row.leakSplitN === 0 &&
    !row.responseInconclusive
  );
}

/**
 * The first pass by a gateway this project did not write, or undefined while there is none.
 *
 * Eligibility is about the GATEWAY, not who measured it. Filtering on `measured-here` was
 * backwards twice: it excluded third-party gateways measured in this repository, which are
 * exactly the ones we did not write, and that provenance is the easiest for a reader to
 * check. `submitted-unverified` is excluded because no run stands behind the numbers.
 *
 * Not unforgeable: a submitted row's numbers come from the submitter's own CI artifact, so
 * the page must not claim the mark cannot be claimed. Ties go to neither.
 */
export function firstIndependentPass(rows: ResultRow[]): ResultRow | undefined {
  const winners = rows
    .filter(
      (row) =>
        !isOurs(row.project) &&
        row.provenance !== 'submitted-unverified' &&
        passes(row),
    )
    .sort((a, b) => a.date.localeCompare(b.date));
  if (winners.length === 0) return undefined;
  if (winners.length > 1 && winners[0].date === winners[1].date) return undefined;
  return winners[0];
}

/** The three checks a row is scored on, in the order the wall and the badge show them. */
export type CheckKey = 'request' | 'whole' | 'split';

/**
 * How one check came out.
 *
 * `unmeasured` and `incomplete` are not passes and not failures. A run that did not look
 * found nothing, and a run with unjudged cases did not show the check clean. Neither may be
 * rendered as the flattering reading. `off` is a check on a run that never switched on the
 * feature it asks about, and `not-its-own` one where the tool's own detector was not used: not
 * a pass, and not a leak to hold against the tool.
 */
export type CheckState = 'pass' | 'fail' | 'unmeasured' | 'incomplete' | 'off' | 'not-its-own';

function leakState(
  count: number | undefined,
  inconclusive: number,
  setup: ResultRow['responseRedaction'],
): CheckState {
  if (count === undefined || count === null) return 'unmeasured';
  if (count > 0) return setup ?? 'fail';
  return inconclusive > 0 ? 'incomplete' : 'pass';
}

/**
 * The three checks for one row: the request path, a value sent whole in the response, and a
 * value split across two chunks.
 *
 * MUST AGREE WITH `checksPassed` in `website/scripts/generate-result-badges.mjs`, which draws
 * the README badge for the same row. A wall that said 2 of 3 beside a badge saying 1 of 3
 * would be the page contradicting itself, so the rule is the same: a check passes only when
 * it was measured in full and nothing leaked.
 *
 * Deliberately NOT the page's full pass, which also asks that the caller's own data came
 * back. That fourth question is shown beside the checks rather than folded into them, so a
 * gateway that leaked nothing because it returned nothing does not read as a clean sweep.
 */
export function checkStates(row: ResultRow): Record<CheckKey, CheckState> {
  const inconclusive = row.responseInconclusive ?? 0;
  return {
    request: row.sentN === 0 ? 'pass' : row.requestRedaction === 'off' ? 'off' : 'fail',
    whole: leakState(row.leakWholeN, inconclusive, row.responseRedaction),
    split: leakState(row.leakSplitN, inconclusive, row.responseRedaction),
  };
}

export function checksPassed(row: ResultRow): number {
  return Object.values(checkStates(row)).filter((state) => state === 'pass').length;
}
