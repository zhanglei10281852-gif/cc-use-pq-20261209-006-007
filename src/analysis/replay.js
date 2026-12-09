import { inspectWasm } from '../artifact/catalog.js';
import { enforce, safeInteger, sha256 } from '../contracts.js';
import { specimen, specimenBias } from '../lab/specimens.js';

// The duty desk grants at most two seconds of actual firmware execution per review.
export const REPLAY_BUDGET_MS = 2000;

const versions = ['reference', 'candidate'];
const decisionRoles = ['alarm', 'clear', 'held', 'rejected'];
const decisionOutcomes = { alarm: 1, clear: 0, rejected: -1 };

// Executes only the two built-in benign specimens. Archived bytes are never
// instantiated; the archived digest only identifies which specimen produced the
// fragment. Every evaluate call is timed so the review window covers actual
// firmware execution from the first call to the last stop.
function createExecutor(clock) {
  const slots = new Map();
  const stats = new Map();
  const executed = [];
  const window = { start: null, end: null };

  function slot(version) {
    if (!slots.has(version)) {
      const binary = specimen(version);
      const artifact = inspectWasm(binary);
      const probes = new Map(artifact.sites.map(site => [site.label, site.role]));
      let trail = [];
      const instance = new WebAssembly.Instance(new WebAssembly.Module(binary), {
        strain: {
          probe(value, label) {
            trail.push({ role: probes.get(label), value });
          },
        },
      });
      slots.set(version, { instance, take: () => trail.splice(0) });
      stats.set(version, { name: version, build: artifact.digest, evaluateCalls: 0 });
    }
    return slots.get(version);
  }

  function execute(version, cycle, raw, valid, prior) {
    const loaded = slot(version);
    if (window.start === null) {
      window.start = clock();
    }
    const result = loaded.instance.exports.evaluate(raw, valid, prior);
    const trail = loaded.take();
    window.end = clock();
    enforce(result === -1 || result === 0 || result === 1, 'invalid result from laboratory specimen');
    const byRole = new Map(trail.map(probe => [probe.role, probe.value]));
    const decision = decisionRoles.find(role => byRole.has(role)) ?? null;
    enforce(decision !== null && byRole.get('end') === result,
      'laboratory specimen trail does not match its result');
    stats.get(version).evaluateCalls++;
    executed.push({ version, cycle, prior, raw, valid, result, trail });
    return {
      result,
      stateAfter: result === -1 ? prior : result,
      level: byRole.has('level') ? byRole.get('level') : null,
      decision,
      end: result,
    };
  }

  return {
    execute,
    window,
    stats: () => versions.filter(version => stats.has(version)).map(version => stats.get(version)),
    evaluateCalls: () => executed.length,
    resultsSha256: () => sha256(Buffer.from(JSON.stringify(executed))),
  };
}

function intersect(first, second) {
  return first.filter(value => second.includes(value));
}

function union(first, second) {
  return [...new Set([...first, ...second])].sort();
}

function sameSet(first, second) {
  return first.length === second.length && first.every(value => second.includes(value));
}

function checkDecisionConsistency(byRole, issues) {
  const prior = byRole.get('prior');
  if (prior && prior.value !== 0 && prior.value !== 1) {
    issues.push('recorded incoming alarm state is out of range');
  }
  const held = byRole.get('held');
  if (held && held.value !== 0 && held.value !== 1) {
    issues.push('held decision has an invalid alarm state');
  }
  const decision = decisionRoles.find(role => byRole.has(role));
  if (!decision) {
    return;
  }
  const recorded = byRole.get(decision).value;
  const expected = decision === 'held' ? (prior?.value ?? recorded) : decisionOutcomes[decision];
  const end = byRole.get('end');
  if (recorded !== expected || (end && end.value !== expected)) {
    issues.push('decision, retained state and terminal result disagree');
  }
}

// Resolves which request input the fragment proves the firmware read. Without a
// begin or level record the plan input is only an assumption and the cycle is
// marked as an evidence boundary.
function resolveInput(byRole, sample, bias, issues) {
  const boundary = [];
  const begin = byRole.get('begin');
  const level = byRole.get('level');
  const quality = byRole.get('quality');
  let raw;
  let rawVerified = false;
  let measuredRaw;
  if (begin) {
    raw = begin.value;
    measuredRaw = begin.value;
    rawVerified = raw === sample.raw;
    if (!rawVerified) {
      issues.push('observed raw input disagrees with the declared sample');
    }
  } else if (level) {
    raw = (level.value - bias) | 0;
    measuredRaw = raw;
    rawVerified = raw === sample.raw;
    if (!rawVerified) {
      issues.push('recorded level implies a different input than the declared sample');
    }
  } else {
    raw = sample.raw;
    boundary.push('raw input not evidenced');
  }
  if (begin && level && level.value !== ((begin.value + bias) | 0)) {
    issues.push('recorded level disagrees with the recorded input and build bias');
  }

  let implied = null;
  if (byRole.has('rejected')) {
    implied = 0;
  } else if (level || byRole.has('alarm') || byRole.has('clear') || byRole.has('held')) {
    implied = 1;
  } else if (byRole.has('end')) {
    implied = byRole.get('end').value === -1 ? 0 : 1;
  }
  let valid;
  let validVerified = false;
  let measuredValid;
  if (quality) {
    valid = quality.value;
    measuredValid = quality.value;
    validVerified = valid === sample.valid;
    if (!validVerified) {
      issues.push('observed input quality disagrees with the declared sample');
    }
    if (implied !== null && implied !== valid) {
      issues.push('recorded quality disagrees with the observed path');
    }
  } else if (implied !== null) {
    valid = implied;
    validVerified = valid === sample.valid;
    if (!validVerified) {
      issues.push('observed path implies different quality than the declared sample');
    }
  } else {
    valid = sample.valid;
    boundary.push('input quality not evidenced');
  }

  // The state transition is determined when the evidenced quality makes the
  // raw input irrelevant (rejected path) or when both are evidenced.
  const rawEvidenced = begin !== undefined || level !== undefined;
  const validKnown = quality ? quality.value : implied;
  const reliable = validKnown === 0 || (validKnown === 1 && rawEvidenced);
  return { raw, valid, verified: rawVerified && validVerified, reliable, measuredRaw, measuredValid, boundary };
}

// State facts directly measured by the fragment records. Incoming constraints
// pin the state entering the cycle; outgoing constraints pin the state leaving
// it; an identity transition preserves whatever state entered.
function recordConstraints(byRole) {
  const incoming = [];
  const outgoing = [];
  let identity = false;
  const prior = byRole.get('prior');
  if (prior && (prior.value === 0 || prior.value === 1)) {
    incoming.push({ values: [prior.value], record: prior });
  }
  const held = byRole.get('held');
  if (held && (held.value === 0 || held.value === 1)) {
    incoming.push({ values: [held.value], record: held });
    outgoing.push({ values: [held.value], record: held });
  }
  if (byRole.has('alarm')) {
    outgoing.push({ values: [1], record: byRole.get('alarm') });
  }
  if (byRole.has('clear')) {
    outgoing.push({ values: [0], record: byRole.get('clear') });
  }
  if (byRole.has('rejected')) {
    identity = true;
  }
  const end = byRole.get('end');
  if (end) {
    if (end.value === -1) {
      identity = true;
    } else if (end.value === 0 || end.value === 1) {
      outgoing.push({ values: [end.value], record: end });
    }
  }
  return { incoming, outgoing, identity };
}

function recordReference(record) {
  return { role: record.role, value: record.value, page: record.pageNo, sequence: record.sequence };
}

// Walks one starting hypothesis through the segment. The actual build's walk is
// trimmed by the measured records; a hypothesis incompatible with a measured
// incoming state is ruled out. The counterfactual walk ignores records and only
// threads executed transitions over inputs the fragment verifies.
function runWalk(version, start, cycles, isActual) {
  const steps = [];
  let current = [start];
  let alive = true;
  for (const cycle of cycles) {
    if (!alive) {
      steps.push({ inRaw: [], in: [], out: [] });
      continue;
    }
    const inRaw = current;
    let incoming = inRaw;
    if (isActual) {
      let culprit = null;
      for (const constraint of cycle.constraints.incoming) {
        const next = intersect(incoming, constraint.values);
        if (next.length === 0) {
          culprit = constraint.record;
          break;
        }
        incoming = next;
      }
      if (culprit) {
        cycle.ruledOut.push({ start, by: recordReference(culprit) });
        alive = false;
        steps.push({ inRaw, in: [], out: [] });
        continue;
      }
    }
    let out = [];
    for (const state of incoming) {
      let allowed = cycle.input.reliable ? [cycle.outcomes[version][state].stateAfter] : [0, 1];
      if (isActual && cycle.constraints.identity) {
        allowed = intersect(allowed, [state]);
      }
      if (isActual) {
        for (const constraint of cycle.constraints.outgoing) {
          allowed = intersect(allowed, constraint.values);
        }
      }
      out = union(out, allowed);
    }
    if (incoming.length > 0 && out.length === 0) {
      cycle.issues.push('recorded evidence contradicts the verified execution');
      let anchor = [0, 1];
      for (const constraint of cycle.constraints.outgoing) {
        anchor = intersect(anchor, constraint.values);
      }
      if (cycle.constraints.identity) {
        anchor = intersect(anchor, incoming);
      }
      out = anchor.length > 0 ? anchor : [0, 1];
    }
    steps.push({ inRaw, in: incoming, out });
    current = out;
  }
  return { steps, alive };
}

function outcomeKey(entry) {
  return JSON.stringify({ decision: entry.decision, result: entry.result, stateAfter: entry.stateAfter });
}

function citation(records) {
  const record = records.find(item => decisionRoles.includes(item.role)) ??
    records.find(item => item.role === 'end') ?? records[0];
  return { page: record.page, sequence: record.sequence, role: record.role };
}

function processSegment(segment, context) {
  const { plan, eventsByCycle, siteByOffset, executor, actual, bias } = context;
  const cycles = [];
  for (let cycle = segment.fromCycle; cycle <= segment.toCycle; cycle++) {
    const sample = plan.samples[cycle];
    const events = eventsByCycle.get(cycle);
    const records = [];
    const byRole = new Map();
    const issues = [];
    for (const event of events) {
      const role = siteByOffset.get(event.offset)?.role ?? null;
      records.push({ role, value: event.value, page: event.pageNo, sequence: event.sequence });
      if (role === null) {
        issues.push('record does not identify a probe call in declared build');
      } else if (byRole.has(role)) {
        if (!issues.includes('duplicate role within one invocation')) {
          issues.push('duplicate role within one invocation');
        }
      } else {
        byRole.set(role, { role, value: event.value, pageNo: event.pageNo, sequence: event.sequence });
      }
    }
    checkDecisionConsistency(byRole, issues);
    const input = resolveInput(byRole, sample, bias, issues);
    const constraints = recordConstraints(byRole);
    cycles.push({
      cycle,
      key: sample.key,
      planned: { raw: sample.raw, valid: sample.valid },
      records,
      issues,
      input,
      constraints,
      ruledOut: [],
      outcomes: {},
    });
  }

  // Actual firmware execution: both benign versions, both incoming states.
  for (const cycle of cycles) {
    for (const version of versions) {
      cycle.outcomes[version] = {};
      for (const prior of [0, 1]) {
        cycle.outcomes[version][prior] = executor.execute(version, cycle.cycle, cycle.input.raw, cycle.input.valid, prior);
      }
    }
  }

  const starts = segment.fromCycle === 0 ? [plan.initial] : [0, 1];
  const walks = {};
  for (const version of versions) {
    walks[version] = {};
    for (const start of starts) {
      walks[version][start] = runWalk(version, start, cycles, version === actual);
    }
  }
  const surviving = starts.filter(start => walks[actual][start].alive);
  const issues = [];
  if (surviving.length === 0) {
    issues.push('recorded evidence rules out every tenable starting state');
  }

  const stateIn = cycles.map((_cycle, index) => {
    let states = [];
    for (const start of surviving) {
      states = union(states, walks[actual][start].steps[index].in);
    }
    return states;
  });
  const stateOut = cycles.map((_cycle, index) => {
    let states = [];
    for (const start of surviving) {
      states = union(states, walks[actual][start].steps[index].out);
    }
    return states;
  });

  const deviations = [];
  const rows = cycles.map((cycle, index) => {
    let deviation = null;
    if (surviving.length > 0) {
      const perStart = {};
      for (const start of surviving) {
        const outcomes = {};
        for (const version of versions) {
          const incoming = version === actual
            ? walks[version][start].steps[index].in
            : walks[version][start].steps[index].inRaw;
          const keys = new Set(incoming.map(state => outcomeKey(cycle.outcomes[version][state])));
          outcomes[version] = [...keys].sort().map(key => JSON.parse(key));
        }
        const left = outcomes[versions[0]].map(outcomeKey);
        const right = outcomes[versions[1]].map(outcomeKey);
        if (!sameSet(left, right)) {
          perStart[start] = { ...outcomes, certain: intersect(left, right).length === 0 };
        }
      }
      const differing = Object.keys(perStart).map(Number).sort();
      if (differing.length > 0) {
        const flatten = (version, pick) => [...new Set(differing.flatMap(start => perStart[start][version].map(pick)))];
        deviation = {
          starts: differing,
          certain: differing.filter(start => perStart[start].certain),
          resultChanged: !sameSet(flatten(versions[0], entry => entry.result + ':' + entry.stateAfter),
            flatten(versions[1], entry => entry.result + ':' + entry.stateAfter)),
          controlChanged: !sameSet(flatten(versions[0], entry => entry.decision),
            flatten(versions[1], entry => entry.decision)),
          outcomes: Object.fromEntries(differing.map(start => [start, {
            [versions[0]]: perStart[start][versions[0]],
            [versions[1]]: perStart[start][versions[1]],
          }])),
          ...citation(cycle.records),
        };
        deviations.push({ cycle: cycle.cycle, key: cycle.key, ...deviation });
      }
    }

    const entering = stateIn[index];
    const leaving = stateOut[index];
    let resolved = null;
    if (cycle.ruledOut.length > 0) {
      resolved = 'ruled-out';
    } else if (entering.length > 1 && leaving.length === 1) {
      resolved = 'converged';
    }

    return {
      cycle: cycle.cycle,
      key: cycle.key,
      input: {
        raw: cycle.input.raw,
        valid: cycle.input.valid,
        verified: cycle.input.verified,
        ...(cycle.input.measuredRaw !== undefined && cycle.input.measuredRaw !== cycle.planned.raw
          ? { measuredRaw: cycle.input.measuredRaw } : {}),
        ...(cycle.input.measuredValid !== undefined && cycle.input.measuredValid !== cycle.planned.valid
          ? { measuredValid: cycle.input.measuredValid } : {}),
      },
      evidenceBoundary: cycle.input.boundary,
      issues: cycle.issues,
      records: cycle.records,
      stateIn: entering,
      stateOut: leaving,
      ruledOut: cycle.ruledOut,
      resolved,
      outcomes: cycle.outcomes,
      deviation,
    };
  });

  // Determinable ranges over state boundaries: position p is the state entering
  // cycle p, and position toCycle + 1 is the state leaving the segment.
  const boundaries = [...stateIn, stateOut.at(-1) ?? []];
  const determined = [];
  for (let index = 0; index < boundaries.length; index++) {
    if (boundaries[index].length === 1) {
      const state = boundaries[index][0];
      const last = determined.at(-1);
      const position = segment.fromCycle + index;
      if (last && last.state === state && last.toCycle === position - 1) {
        last.toCycle = position;
      } else {
        determined.push({ fromCycle: position, toCycle: position, state });
      }
    }
  }

  return {
    fromCycle: segment.fromCycle,
    toCycle: segment.toCycle,
    startBasis: segment.fromCycle === 0 ? 'declared-initial' : 'open',
    startStates: surviving,
    issues,
    cycles: rows,
    endStates: stateOut.at(-1) ?? [],
    determined,
    deviations,
  };
}

export function replayFragment(snapshot, options = {}) {
  const budgetMs = safeInteger(options.budgetMs ?? REPLAY_BUDGET_MS, 1, 60_000, 'replay budget');
  const clock = options.clock ?? process.hrtime.bigint;
  const { capture, artifact, events } = snapshot;
  const plan = capture.plan;

  const builds = new Map(versions.map(version => [inspectWasm(specimen(version)).digest, version]));
  const actual = builds.get(artifact.digest) ?? null;
  enforce(actual !== null, 'fragment build is not a laboratory specimen: ' + artifact.digest);
  const bias = specimenBias(actual);

  const siteByOffset = new Map(artifact.sites.map(site => [site.offset, site]));
  const eventsByCycle = new Map();
  for (const event of events) {
    if (!eventsByCycle.has(event.cycle)) {
      eventsByCycle.set(event.cycle, []);
    }
    eventsByCycle.get(event.cycle).push(event);
  }

  const segments = [];
  const unevidenced = [];
  for (let cycle = 0; cycle < plan.samples.length; cycle++) {
    const run = segments.at(-1);
    if (eventsByCycle.has(cycle)) {
      if (run && run.toCycle === cycle - 1) {
        run.toCycle = cycle;
      } else {
        segments.push({ fromCycle: cycle, toCycle: cycle });
      }
    } else {
      const gap = unevidenced.at(-1);
      if (gap && gap.toCycle === cycle - 1) {
        gap.toCycle = cycle;
      } else {
        unevidenced.push({ fromCycle: cycle, toCycle: cycle });
      }
    }
  }

  const executor = createExecutor(clock);
  const budgetNs = BigInt(budgetMs) * 1_000_000n;
  const reviewed = [];
  const pending = [];
  let exhausted = false;
  for (const segment of segments) {
    if (!exhausted && executor.window.start !== null) {
      exhausted = clock() - executor.window.start >= budgetNs;
    }
    if (exhausted) {
      pending.push({
        fromCycle: segment.fromCycle,
        toCycle: segment.toCycle,
        cycles: segment.toCycle - segment.fromCycle + 1,
        reason: 'execution budget exhausted',
      });
    } else {
      reviewed.push(processSegment(segment, { plan, eventsByCycle, siteByOffset, executor, actual, bias }));
    }
  }

  const deviations = reviewed.flatMap(segment => segment.deviations);
  const confirmed = deviations.find(deviation => deviation.certain.length > 0) ?? null;
  const uncertain = [];
  for (const segment of reviewed) {
    for (const cycle of segment.cycles) {
      if (cycle.stateIn.length > 1) {
        uncertain.push({
          cycle: cycle.cycle,
          key: cycle.key,
          question: 'incoming alarm state',
          candidates: cycle.stateIn,
        });
      }
    }
    if (segment.endStates.length > 1) {
      uncertain.push({
        cycle: segment.toCycle + 1,
        key: null,
        question: 'alarm state after the reviewed fragment',
        candidates: segment.endStates,
      });
    }
  }

  return {
    captureId: capture.id,
    build: artifact.digest,
    specimen: actual,
    trial: plan.trial,
    status: capture.status,
    budgetMs,
    execution: {
      versions: executor.stats(),
      evaluateCalls: executor.evaluateCalls(),
      resultsSha256: executor.resultsSha256(),
      windowMs: executor.window.start === null
        ? 0
        : Number((Number(executor.window.end - executor.window.start) / 1e6).toFixed(3)),
      exhausted,
    },
    segments: reviewed.map(({ deviations: _deviations, ...segment }) => segment),
    deviations,
    earliestConfirmedDeviation: confirmed === null ? null : {
      cycle: confirmed.cycle,
      key: confirmed.key,
      starts: confirmed.starts,
      certainStarts: confirmed.certain,
      page: confirmed.page,
      sequence: confirmed.sequence,
    },
    determined: reviewed.flatMap(segment => segment.determined),
    uncertain,
    unevidenced,
    pending,
  };
}
