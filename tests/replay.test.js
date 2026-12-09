import test from 'node:test';
import assert from 'node:assert/strict';
import { replayFragment, REPLAY_BUDGET_MS } from '../src/analysis/replay.js';
import { EvidenceLedger } from '../src/capture/ledger.js';
import { decodePage, encodePage } from '../src/capture/page.js';
import { sha256 } from '../src/contracts.js';
import { fragmentReviewCapture } from '../src/lab/replay-review.js';
import { specimen } from '../src/lab/specimens.js';
import { loadTrial, oneSample, registerTrial, runTrial } from './helpers.js';

function createLedger(t) {
  const ledger = new EvidenceLedger(':memory:', { writable: true });
  t.after(() => ledger.close());
  return ledger;
}

function archivePages(ledger, trial, pages) {
  registerTrial(ledger, trial);
  for (const page of pages) {
    ledger.ingest(page);
  }
  ledger.seal(trial.captureId, trial.lastSequence);
  return ledger.snapshot(trial.captureId);
}

function reviewSnapshot(ledger) {
  const { captured, pages } = fragmentReviewCapture();
  return archivePages(ledger, captured, pages);
}

test('fragment replay keeps tenable starts, rules out histories and scopes deviations', t => {
  const ledger = createLedger(t);
  const review = replayFragment(reviewSnapshot(ledger));

  assert.equal(review.budgetMs, REPLAY_BUDGET_MS);
  assert.equal(review.specimen, 'candidate');
  assert.equal(review.status, 'sealed');
  assert.deepEqual(review.unevidenced, [{ fromCycle: 0, toCycle: 0 }, { fromCycle: 4, toCycle: 4 }]);
  assert.deepEqual(review.pending, []);

  // Real execution evidence: both benign versions actually ran.
  assert.deepEqual(review.execution.versions.map(version => version.name), ['reference', 'candidate']);
  assert.equal(review.execution.evaluateCalls, 28);
  assert.match(review.execution.resultsSha256, /^[a-f0-9]{64}$/);
  assert.equal(review.execution.exhausted, false);
  assert.equal(review.execution.windowMs >= 0, true);

  const [deadZone, settled] = review.segments;
  assert.equal(deadZone.startBasis, 'open');

  // The measured prior probe at the spike cycle rules out the start-0 history,
  // which retroactively determines the whole first segment.
  assert.deepEqual(deadZone.startStates, [1]);
  const spike = deadZone.cycles.find(cycle => cycle.key === 'spike');
  assert.equal(spike.resolved, 'ruled-out');
  assert.equal(spike.ruledOut.length, 1);
  assert.equal(spike.ruledOut[0].start, 0);
  assert.equal(spike.ruledOut[0].by.role, 'prior');
  assert.equal(spike.ruledOut[0].by.value, 1);
  const proof = ledger.evidence(review.captureId, spike.ruledOut[0].by.sequence);
  assert.equal(proof[0].pageNo, spike.ruledOut[0].by.page);
  assert.deepEqual(deadZone.determined, [{ fromCycle: 1, toCycle: 4, state: 1 }]);

  // The output-only rejected cycle cannot prove which input was read.
  const dropout = deadZone.cycles.find(cycle => cycle.key === 'dropout');
  assert.deepEqual(dropout.evidenceBoundary, ['raw input not evidenced']);
  assert.equal(dropout.input.verified, false);
  assert.equal(dropout.input.valid, 0);
  assert.equal(dropout.outcomes.candidate[0].decision, 'rejected');
  assert.equal(dropout.outcomes.candidate[0].stateAfter, 0);
  assert.equal(dropout.outcomes.candidate[1].stateAfter, 1);

  // Verified inputs come from measured begin/level records.
  const coast = deadZone.cycles.find(cycle => cycle.key === 'coast');
  assert.equal(coast.input.verified, true);
  assert.equal(coast.input.raw, 16);
  assert.deepEqual(coast.evidenceBoundary, []);

  // Second segment: both histories stay tenable until the explicit trigger.
  assert.deepEqual(settled.startStates, [0, 1]);
  const edge = settled.cycles.find(cycle => cycle.key === 'edge');
  assert.equal(edge.resolved, 'converged');
  assert.deepEqual(edge.stateIn, [0, 1]);
  assert.deepEqual(edge.stateOut, [1]);
  assert.equal(edge.deviation.starts.join(','), '0,1');
  assert.equal(edge.deviation.certain.join(','), '0,1');
  assert.equal(edge.deviation.resultChanged, true);
  assert.equal(edge.deviation.controlChanged, true);

  // The inherited difference at the next cycle holds only under the start-0
  // history; treating one history as true would misread it as a regression.
  const settle = settled.cycles.find(cycle => cycle.key === 'settle');
  assert.deepEqual(settle.deviation.starts, [0]);
  assert.deepEqual(settle.deviation.certain, [0]);
  assert.equal(settle.deviation.resultChanged, true);
  assert.equal(settle.deviation.controlChanged, false);
  assert.deepEqual(settle.deviation.outcomes[0].reference, [{ decision: 'held', result: 0, stateAfter: 0 }]);
  assert.deepEqual(settle.deviation.outcomes[0].candidate, [{ decision: 'held', result: 1, stateAfter: 1 }]);

  // Earliest evidence-based deviation cites its original page position.
  assert.equal(review.earliestConfirmedDeviation.key, 'edge');
  assert.deepEqual(review.earliestConfirmedDeviation.starts, [0, 1]);
  const deviationProof = ledger.evidence(review.captureId, review.earliestConfirmedDeviation.sequence);
  assert.equal(deviationProof[0].pageNo, review.earliestConfirmedDeviation.page);
  assert.equal(deviationProof[0].record.cycle, 7);

  // Judgments that remain uncertain after all evidence is applied.
  assert.deepEqual(review.uncertain.map(item => item.cycle), [5, 6, 7]);
  assert.equal(review.uncertain[0].question, 'incoming alarm state');
  assert.deepEqual(settled.determined, [{ fromCycle: 8, toCycle: 9, state: 1 }]);
});

test('a complete capture replays from the declared initial state', t => {
  const ledger = createLedger(t);
  const review = replayFragment(loadTrial(ledger, runTrial('candidate')));

  assert.equal(review.segments.length, 1);
  assert.equal(review.segments[0].startBasis, 'declared-initial');
  assert.deepEqual(review.segments[0].startStates, [0]);
  assert.deepEqual(review.uncertain, []);
  assert.deepEqual(review.deviations.map(deviation => deviation.key), ['fall', 'ramp', 'steady']);
  assert.equal(review.earliestConfirmedDeviation.key, 'fall');
  const fall = review.deviations[0];
  assert.equal(fall.controlChanged, true);
  assert.equal(fall.resultChanged, false);
  const ramp = review.deviations[1];
  assert.equal(ramp.resultChanged, true);
  assert.deepEqual(review.pending, []);
  assert.equal(review.execution.evaluateCalls, 32);
});

test('execution budget exhaustion stops firmware execution and lists unreviewed segments', t => {
  const ledger = createLedger(t);
  const snapshot = reviewSnapshot(ledger);
  let ticks = 0;
  // The first segment takes 13 clock reads (12 evaluate calls); the clock then
  // jumps past the two-second budget before the second segment starts.
  const scripted = () => (++ticks <= 13 ? 1_000_000_000n : 4_000_000_000n);
  const review = replayFragment(snapshot, { clock: scripted });

  assert.equal(review.execution.exhausted, true);
  assert.equal(review.execution.evaluateCalls, 12);
  assert.equal(review.execution.windowMs, 0);
  assert.equal(review.segments.length, 1);
  assert.equal(review.segments[0].fromCycle, 1);
  assert.deepEqual(review.pending, [{
    fromCycle: 5,
    toCycle: 8,
    cycles: 4,
    reason: 'execution budget exhausted',
  }]);
  assert.deepEqual(review.deviations, []);
  assert.equal(review.earliestConfirmedDeviation, null);
  assert.equal(review.execution.resultsSha256.length, 64);
});

test('a fragment whose build is not a laboratory specimen cannot be replayed', t => {
  const ledger = createLedger(t);
  const foreign = Buffer.from(specimen('candidate'));
  const padding = foreign.indexOf(Buffer.from([1, 1, 1, 1, 1, 1, 1]));
  foreign[padding] = 0x41;
  foreign[padding + 1] = 0x00;
  foreign[padding + 2] = 0x1a;
  assert.equal(WebAssembly.validate(foreign), true);
  const digest = sha256(foreign);

  const trial = runTrial('candidate');
  ledger.register(foreign);
  ledger.declare(trial.captureId, digest, trial.plan);
  for (const page of trial.pages) {
    ledger.ingest(encodePage({ ...decodePage(page), digest }));
  }
  ledger.seal(trial.captureId, trial.lastSequence);
  assert.throws(() => replayFragment(ledger.snapshot(trial.captureId)), /not a laboratory specimen/);
});

test('evidence that rules out every tenable start is flagged instead of replayed over', t => {
  const ledger = createLedger(t);
  const trial = runTrial('reference', {}, oneSample(25, 1, 0));
  registerTrial(ledger, trial);
  const page = decodePage(trial.pages[0]);
  page.records[1].value = 1;
  const snapshot = archivePages(ledger, trial, [encodePage(page), ...trial.pages.slice(1)]);

  const review = replayFragment(snapshot);
  assert.deepEqual(review.segments[0].startStates, []);
  assert.deepEqual(review.segments[0].issues, ['recorded evidence rules out every tenable starting state']);
  const cycle = review.segments[0].cycles[0];
  assert.equal(cycle.resolved, 'ruled-out');
  assert.equal(cycle.ruledOut[0].by.role, 'prior');
  assert.deepEqual(cycle.stateIn, []);
  assert.deepEqual(review.deviations, []);
});

test('an open capture replays its evidenced cycles without a sealed tail', t => {
  const ledger = createLedger(t);
  const trial = runTrial('reference');
  registerTrial(ledger, trial);
  ledger.ingest(trial.pages[1]);
  const snapshot = ledger.snapshot(trial.captureId);
  const review = replayFragment(snapshot);

  assert.equal(review.status, 'open');
  assert.equal(review.segments.length, 1);
  assert.equal(review.segments[0].fromCycle, 1);
  assert.equal(review.segments[0].startBasis, 'open');
  assert.deepEqual(review.unevidenced, [
    { fromCycle: 0, toCycle: 0 },
    { fromCycle: 2, toCycle: trial.plan.samples.length - 1 },
  ]);
  assert.equal(review.execution.evaluateCalls, 4);
});

test('input and quality records that disagree with the plan are surfaced', t => {
  const ledger = createLedger(t);
  const trial = runTrial('reference', {}, oneSample(20, 1, 0));
  registerTrial(ledger, trial);
  const page = decodePage(trial.pages[0]);
  page.records[0].value = 21;
  page.records[2].value = 0;
  const snapshot = archivePages(ledger, trial, [encodePage(page), ...trial.pages.slice(1)]);

  const review = replayFragment(snapshot);
  const cycle = review.segments[0].cycles[0];
  assert.equal(cycle.input.verified, false);
  assert.equal(cycle.input.measuredRaw, 21);
  assert.equal(cycle.input.measuredValid, 0);
  assert.equal(cycle.issues.some(issue => issue.includes('raw input')), true);
  assert.equal(cycle.issues.some(issue => issue.includes('quality')), true);
  // The executed outcome follows the measured input, not the planned one.
  assert.equal(cycle.outcomes.reference[0].decision, 'rejected');
});
