import { replayFragment } from '../analysis/replay.js';
import { inspectWasm } from '../artifact/catalog.js';
import { EvidenceLedger } from '../capture/ledger.js';
import { decodePage } from '../capture/page.js';
import { enforce } from '../contracts.js';
import { captureTrial } from './capture.js';

// Review plan for a mid-experiment fragment. Cycle 0 and 4 are dropped from the
// archive, so the retained evidence starts with an undetermined alarm hold bit.
// Dead-zone readings keep both candidate histories alive until the spike cycle
// and the measured prior probe settle the state.
export function fragmentReviewPlan() {
  return {
    trial: 'fragment-review',
    initial: 0,
    samples: [
      { key: 'warmup', raw: 24, valid: 1 },
      { key: 'coast', raw: 16, valid: 1 },
      { key: 'dropout', raw: 30, valid: 0 },
      { key: 'spike', raw: 22, valid: 1 },
      { key: 'drop', raw: 8, valid: 1 },
      { key: 'calm', raw: 14, valid: 1 },
      { key: 'drift', raw: 13, valid: 1 },
      { key: 'edge', raw: 18, valid: 1 },
      { key: 'settle', raw: 15, valid: 1 },
    ],
  };
}

// Records retained per cycle. Cycles absent from the map are dropped entirely,
// and a null role list keeps the cycle's complete record set.
const fragmentRoles = new Map([
  [1, ['quality', 'level']],
  [2, ['quality', 'rejected']],
  [3, null],
  [5, ['quality', 'level']],
  [6, ['quality', 'level']],
  [7, ['quality', 'level', 'alarm', 'end']],
  [8, null],
]);

function fragmentPages(captured) {
  const roles = new Map(inspectWasm(captured.binary).sites.map(site => [site.offset, site.role]));
  return captured.pages.filter(page => {
    const record = decodePage(page).records[0];
    const kept = fragmentRoles.get(record.cycle);
    return kept === null || (kept !== undefined && kept.includes(roles.get(record.offset)));
  });
}

function archiveFragment(ledger, captured, pages) {
  ledger.register(captured.binary);
  ledger.declare(captured.captureId, captured.digest, captured.plan);
  for (const page of pages.toReversed()) {
    ledger.ingest(page);
  }
  ledger.seal(captured.captureId, captured.lastSequence);
  return ledger.snapshot(captured.captureId);
}

export function fragmentReviewCapture() {
  const captured = captureTrial('candidate', fragmentReviewPlan(), { pageSize: 1 });
  return { captured, pages: fragmentPages(captured) };
}

export function runReplayReview() {
  const { captured, pages } = fragmentReviewCapture();
  const ledger = new EvidenceLedger(':memory:', { writable: true });
  try {
    const snapshot = archiveFragment(ledger, captured, pages);
    const review = replayFragment(snapshot);

    enforce(review.budgetMs === 2000 && review.execution.exhausted === false,
      'fragment review did not run under the two-second execution budget');
    enforce(review.execution.evaluateCalls === 28 &&
      review.execution.versions.length === 2 &&
      review.execution.versions.every(version => version.evaluateCalls === 14),
    'fragment review did not execute both benign firmware versions');
    enforce(/^[a-f0-9]{64}$/.test(review.execution.resultsSha256),
      'fragment review lacks a digest over actual execution results');
    enforce(review.segments.length === 2 && review.pending.length === 0,
      'fragment review did not review every retained segment');

    const [deadZone, settled] = review.segments;
    enforce(deadZone.fromCycle === 1 && deadZone.toCycle === 3 &&
      deadZone.startStates.length === 1 && deadZone.startStates[0] === 1,
    'measured prior probe did not settle the dead-zone starting state');
    const dropout = deadZone.cycles.find(cycle => cycle.key === 'dropout');
    enforce(dropout.evidenceBoundary.includes('raw input not evidenced'),
      'output-only cycle was not marked as an evidence boundary');
    const spike = deadZone.cycles.find(cycle => cycle.key === 'spike');
    enforce(spike.resolved === 'ruled-out' && spike.ruledOut[0].start === 0 &&
      spike.ruledOut[0].by.role === 'prior',
    'the measured prior probe did not rule out the competing history');
    enforce(deadZone.determined.some(range => range.state === 1 && range.fromCycle === 1 && range.toCycle === 4),
      'ruling out a candidate did not extend the determinable range');

    enforce(settled.fromCycle === 5 && settled.toCycle === 8 &&
      settled.startStates.join(',') === '0,1',
    'the second segment did not keep both candidate histories tenable');
    const edge = settled.cycles.find(cycle => cycle.key === 'edge');
    enforce(edge.resolved === 'converged' && edge.stateOut.join(',') === '1',
      'the explicit trigger did not converge the two histories');
    enforce(edge.deviation && edge.deviation.starts.join(',') === '0,1' &&
      edge.deviation.certain.join(',') === '0,1',
    'the trigger cycle deviation was not confirmed under every tenable start');
    const settle = settled.cycles.find(cycle => cycle.key === 'settle');
    enforce(settle.deviation && settle.deviation.starts.join(',') === '0',
      'the inherited deviation was not scoped to the histories it holds under');
    enforce(review.earliestConfirmedDeviation?.key === 'edge' &&
      review.earliestConfirmedDeviation.starts.join(',') === '0,1',
    'the earliest confirmed deviation was not identified');
    enforce([5, 6, 7].every(cycle => review.uncertain.some(item => item.cycle === cycle)) &&
      !review.uncertain.some(item => item.cycle === 1),
    'still-uncertain judgments were not reported correctly');

    const proof = ledger.evidence(review.captureId, review.earliestConfirmedDeviation.sequence);
    enforce(proof.some(source => source.pageNo === review.earliestConfirmedDeviation.page),
      'the earliest confirmed deviation does not cite its original page');

    // The same fragment under an exhausted execution budget: the clock jumps
    // past two seconds once the first segment has been executed (13 clock
    // reads), so the second segment must remain unreviewed.
    let ticks = 0;
    const scriptedClock = () => (++ticks <= 13 ? 1_000_000_000n : 4_000_000_000n);
    const timedOut = replayFragment(snapshot, { clock: scriptedClock });
    enforce(timedOut.execution.exhausted === true && timedOut.execution.evaluateCalls === 12,
      'budget exhaustion did not stop firmware execution');
    enforce(timedOut.segments.length === 1 && timedOut.segments[0].fromCycle === 1,
      'budget exhaustion lost the already reviewed segment');
    enforce(timedOut.pending.length === 1 && timedOut.pending[0].fromCycle === 5 &&
      timedOut.pending[0].toCycle === 8 && timedOut.pending[0].cycles === 4,
    'budget exhaustion did not report the unreviewed fragment scope');
    enforce(timedOut.deviations.length === 0 && timedOut.earliestConfirmedDeviation === null,
      'unreviewed fragments must not produce deviation findings');

    return { review, timedOut, proof };
  } finally {
    ledger.close();
  }
}
