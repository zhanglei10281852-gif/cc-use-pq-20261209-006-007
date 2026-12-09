import { performance } from 'node:perf_hooks';
import { enforce } from '../src/contracts.js';
import { runDemo } from '../src/lab/demo.js';
import { stressTrial } from '../src/lab/evaluate-stress.js';
import { runReplayReview } from '../src/lab/replay-review.js';

const started = performance.now();
const { comparison, limitedComparison, limited, proof } = runDemo();
const replayReview = runReplayReview();
const stress = stressTrial(6000);
const wallTimeMs = Number((performance.now() - started).toFixed(2));
enforce(wallTimeMs <= 30_000, 'full laboratory acceptance exceeded 30 seconds');
enforce(stress.processPeakRssKiB <= 512 * 1024, 'full laboratory acceptance exceeded 512 MiB peak RSS');

const { review, timedOut, proof: deviationProof } = replayReview;
console.log(JSON.stringify({
  completeComparison: comparison.summary,
  incompleteComparison: limitedComparison.summary,
  incompleteSamples: limitedComparison.unavailable,
  missingSequences: limited.gaps,
  rawWitness: proof,
  replay: {
    budgetMs: review.budgetMs,
    execution: review.execution,
    segments: review.segments.map(({ fromCycle, toCycle, startBasis, startStates, determined }) =>
      ({ fromCycle, toCycle, startBasis, startStates, determined })),
    deviations: review.deviations.map(({ cycle, key, starts, certain, resultChanged, controlChanged, page, sequence }) =>
      ({ cycle, key, starts, certain, resultChanged, controlChanged, page, sequence })),
    earliestConfirmedDeviation: review.earliestConfirmedDeviation,
    determined: review.determined,
    uncertain: review.uncertain,
    unevidenced: review.unevidenced,
    deviationProof,
    timeout: {
      execution: timedOut.execution,
      reviewedSegments: timedOut.segments.map(({ fromCycle, toCycle }) => ({ fromCycle, toCycle })),
      pending: timedOut.pending,
    },
  },
  stress,
  wallTimeMs,
}, (_key, item) => typeof item === 'bigint' ? String(item) : item, 2));
