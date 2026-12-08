import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  evaluateTransition,
  profileFingerprint,
  seccompAllowsSyscall,
} from '../src/index.js';
import {
  twoContainerScenario,
  restartEvent,
  rollbackEvent,
  seccompProfile,
  appArmorProfile,
} from './helpers/scenario-builder.js';

const BASE_TIME = Date.parse('2026-12-09T00:00:00.000Z');
const at = (seconds) => new Date(BASE_TIME + seconds * 1000).toISOString();
const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cliPath = path.join(repositoryRoot, 'bin', 'validate-scenario.js');
const recoveryExamplePath = path.join(repositoryRoot, 'examples', 'node-recovery-scenario.json');

function makeScenario(events, overrides = {}) {
  return twoContainerScenario({ events, ...overrides });
}

function profileFile(scenario, kind, reference) {
  return scenario.node.profileFiles.find((file) => file.kind === kind && file.reference === reference);
}

function withoutWorkerSeccomp(events, overrides = {}) {
  const scenario = makeScenario(events, overrides);
  scenario.node.profileFiles = scenario.node.profileFiles.filter(
    (file) => !(file.kind === 'seccomp' && file.reference === 'seccomp/worker.json'),
  );
  return scenario;
}

function syncApiSeccomp(seconds, extra = {}) {
  return {
    type: 'profile-synced',
    at: at(seconds),
    kind: 'seccomp',
    profile: 'seccomp/api.json',
    version: 'v2',
    content: seccompProfile(),
    ...extra,
  };
}

test('profile fingerprints are deterministic and sensitive to content', () => {
  assert.equal(profileFingerprint({ a: 1, b: 2 }), profileFingerprint({ b: 2, a: 1 }));
  assert.notEqual(profileFingerprint({ a: 1 }), profileFingerprint({ a: 2 }));
  assert.match(profileFingerprint('localhost/api'), /^fnv1a-[0-9a-f]{8}$/);
});

test('version advancement after a restart marks the old binding stale and requires Pod-wide rollback', () => {
  const scenario = makeScenario([restartEvent(at(10))]);
  scenario.events.push(syncApiSeccomp(70));

  const result = evaluateTransition(scenario);
  const incident = result.staleProfiles.incidents.find(
    (item) => item.container === 'api' && item.kind === 'seccomp',
  );

  assert.equal(result.staleProfiles.detected, true);
  assert.ok(incident);
  assert.ok(incident.reasons.includes('PROFILE_VERSION_ADVANCED'));
  assert.ok(result.findings.some((finding) => finding.code === 'PROFILE_STALE'));
  assert.equal(result.applied, false);
  assert.equal(result.status, 'partial-rollback-required');
  assert.equal(result.rollback.required, true);
  assert.equal(result.rollback.scope, 'pod');
  assert.deepEqual(result.rollback.containers.map((container) => container.name), ['api', 'worker']);
  assert.match(result.rollback.reason, /Stale profile binding/);
});

test('AppArmor content drift marks the bound profile stale', () => {
  const scenario = makeScenario([restartEvent(at(10))]);
  scenario.events.push({
    type: 'profile-synced',
    at: at(70),
    kind: 'appArmor',
    profile: 'localhost/api',
    mode: 'enforce',
    content: `${appArmorProfile('localhost/api')}\n# rotated local policy\n`,
  });

  const result = evaluateTransition(scenario);
  const incident = result.staleProfiles.incidents.find(
    (item) => item.container === 'api' && item.kind === 'appArmor',
  );

  assert.ok(incident);
  assert.ok(incident.reasons.includes('PROFILE_CONTENT_FINGERPRINT_CHANGED'));
  assert.equal(result.applied, false);
});

test('a later rebinding restart does not erase the historical stale incident', () => {
  const scenario = makeScenario([
    restartEvent(at(10)),
    syncApiSeccomp(70),
    restartEvent(at(90), 'Rebind api to generation v2'),
  ]);

  const result = evaluateTransition(scenario);

  assert.equal(result.staleProfiles.count, 1);
  assert.equal(result.containers[0].profileBinding.seccomp.version, 'v2');
  assert.equal(result.containers[0].stale, null);
  assert.equal(result.applied, false);
  assert.equal(result.rollback.status, 'required');
});

test('atomic rollback and restart closes the stale-profile incident for every container', () => {
  const scenario = makeScenario([
    restartEvent(at(10)),
    syncApiSeccomp(70),
    rollbackEvent(at(90)),
    restartEvent(at(100), 'Rollback restart'),
  ]);

  const result = evaluateTransition(scenario);

  assert.equal(result.status, 'rolled-back');
  assert.equal(result.rollback.status, 'completed');
  assert.equal(result.staleProfiles.count, 1);
  for (const container of result.containers) {
    assert.equal(container.status, 'rolled-back');
    assert.equal(container.stale, null);
    assert.equal(container.effective.seccomp.type, 'RuntimeDefault');
    assert.equal(container.effective.appArmor.type, 'RuntimeDefault');
  }
});

test('a permissive seccomp default allow is a security downgrade and cannot be applied', () => {
  const scenario = makeScenario([restartEvent(at(10))]);
  profileFile(scenario, 'seccomp', 'seccomp/api.json').content = {
    defaultAction: 'SCMP_ACT_ALLOW',
    syscalls: [],
  };

  const result = evaluateTransition(scenario);
  const api = result.containers.find((container) => container.name === 'api');

  assert.equal(api.status, 'weak-security-profile');
  assert.equal(api.security.downgraded, true);
  assert.equal(seccompAllowsSyscall(api.effective.seccomp, 'ptrace'), true);
  assert.equal(result.security.downgradeDetected, true);
  assert.ok(result.findings.some((finding) => finding.code === 'SECURITY_DOWNGRADE'));
  assert.equal(result.applied, false);
  assert.equal(result.rollback.required, true);
});

test('AppArmor complain mode is not enforcing and triggers a downgrade', () => {
  const scenario = makeScenario([restartEvent(at(10))]);
  profileFile(scenario, 'appArmor', 'localhost/api').mode = 'complain';

  const result = evaluateTransition(scenario);
  const api = result.containers.find((container) => container.name === 'api');

  assert.equal(api.status, 'weak-security-profile');
  assert.equal(api.effective.appArmor.mode, 'complain');
  assert.equal(api.security.downgraded, true);
  assert.ok(result.findings.some((finding) => finding.code === 'APPARMOR_COMPLAIN_MODE'));
  assert.ok(result.findings.some((finding) => finding.code === 'SECURITY_DOWNGRADE'));
  assert.equal(result.applied, false);
});

test('one weak container produces a Pod-wide partial switch and rollback plan', () => {
  const scenario = makeScenario([restartEvent(at(10))]);
  profileFile(scenario, 'seccomp', 'seccomp/worker.json').content = {
    defaultAction: 'SCMP_ACT_ALLOW',
    syscalls: [],
  };

  const result = evaluateTransition(scenario);

  assert.equal(result.partialSwitch.detected, true);
  assert.deepEqual(result.partialSwitch.enforcedContainers, ['api']);
  assert.equal(result.rollback.scope, 'pod');
  assert.deepEqual(result.rollback.containers.map((container) => container.name), ['api', 'worker']);
  assert.equal(result.applied, false);
});

test('capacity gate rejects drops above 20 percent and accepts the boundary', () => {
  const tooMuch = makeScenario([restartEvent(at(10))], {
    capacity: {
      baseline: 100,
      limitDropRatio: 0.2,
      samples: [{ at: at(20), phase: 'migration', capacity: 75 }],
    },
  });
  const rejected = evaluateTransition(tooMuch);
  assert.equal(rejected.capacity.passed, false);
  assert.equal(rejected.capacity.observedDropRatio, 0.25);
  assert.ok(rejected.findings.some((finding) => finding.code === 'CAPACITY_DROP_EXCEEDED'));
  assert.equal(rejected.rollback.required, true);

  const boundary = makeScenario([restartEvent(at(10))], {
    capacity: { baseline: 100, samples: [{ at: at(20), phase: 'migration', capacity: 80 }] },
  });
  const accepted = evaluateTransition(boundary);
  assert.equal(accepted.capacity.passed, true);
  assert.equal(accepted.applied, true);

  const eventSample = makeScenario([
    restartEvent(at(10)),
    { type: 'capacity-sample', at: at(20), capacity: 70 },
  ], { capacity: { baseline: 100 } });
  const fromEvent = evaluateTransition(eventSample);
  assert.equal(fromEvent.capacity.passed, false);
  assert.equal(fromEvent.capacity.observedDropRatio, 0.3);
});

test('recovered scheduling latency must remain within the baseline bound', () => {
  const tooSlow = makeScenario([restartEvent(at(10))], {
    scheduling: { baselineDelayMs: 300, recovered: [{ at: at(20), delayMs: 320 }] },
  });
  const rejected = evaluateTransition(tooSlow);
  assert.equal(rejected.scheduling.passed, false);
  assert.equal(rejected.scheduling.recoveredMaxDelayMs, 320);
  assert.ok(rejected.findings.some((finding) => finding.code === 'SCHEDULING_LATENCY_BASELINE_EXCEEDED'));
  assert.equal(rejected.rollback.required, true);

  const withinBaseline = makeScenario([restartEvent(at(10))], {
    scheduling: { baselineDelayMs: 300, upperBoundMs: 400, recovered: [{ at: at(20), delayMs: 320 }] },
  });
  const accepted = evaluateTransition(withinBaseline);
  assert.equal(accepted.scheduling.passed, true);
  assert.equal(accepted.applied, true);
});

test('a capacity SLO failure closes through atomic Pod rollback and restart', () => {
  const scenario = makeScenario([
    restartEvent(at(10)),
    rollbackEvent(at(80)),
    restartEvent(at(90), 'Rollback after capacity breach'),
  ], {
    capacity: { baseline: 100, samples: [{ at: at(20), capacity: 70 }] },
  });

  const result = evaluateTransition(scenario);

  assert.equal(result.status, 'rolled-back');
  assert.equal(result.rollback.status, 'completed');
  assert.equal(result.applied, false);
  assert.ok(result.findings.some((finding) => finding.code === 'CAPACITY_DROP_EXCEEDED'));
  assert.ok(result.findings.some((finding) => finding.code === 'ROLLBACK_COMPLETED'));
  assert.ok(result.containers.every((container) => (
    container.effective.seccomp.type === 'RuntimeDefault'
    && container.effective.appArmor.type === 'RuntimeDefault'
  )));
});

test('timestamped restart and sync events are replayed in chronological order when shuffled', () => {
  const scenario = withoutWorkerSeccomp([
    restartEvent(at(100), 'Listed before synchronization'),
    {
      type: 'profile-synced',
      at: at(50),
      kind: 'seccomp',
      profile: 'seccomp/worker.json',
      content: seccompProfile(),
    },
  ]);

  const result = evaluateTransition(scenario);

  assert.deepEqual(result.timeline.map((record) => record.type), ['profile-synced', 'pod-restart']);
  assert.equal(result.timeline[1].sequence, 1);
  assert.equal(result.containers[1].node.seccomp.status, 'ready');
  assert.equal(result.applied, true);
});

test('evaluation does not mutate the caller scenario', () => {
  const scenario = makeScenario([restartEvent(at(10))], {
    capacity: { baseline: 100, samples: [{ at: at(20), capacity: 80 }] },
  });
  const before = JSON.stringify(scenario);

  evaluateTransition(scenario);

  assert.equal(JSON.stringify(scenario), before);
});

test('unknown event types fail validation instead of being ignored', () => {
  const scenario = makeScenario([{ type: 'configuration-update', at: at(1) }]);
  assert.throws(() => evaluateTransition(scenario), /Unknown event type/);
});

test('node-recovery example reports stale detection, passing SLO gates, and completed rollback', () => {
  const run = spawnSync(process.execPath, [cliPath, recoveryExamplePath], {
    cwd: repositoryRoot,
    encoding: 'utf8',
  });
  assert.equal(run.status, 0, run.stderr);
  const output = JSON.parse(run.stdout);
  assert.equal(output.mode, 'local-simulation');
  assert.equal(output.status, 'rolled-back');
  assert.equal(output.rollback.status, 'completed');
  assert.equal(output.staleProfiles.detected, true);
  assert.equal(output.capacity.passed, true);
  assert.equal(output.scheduling.passed, true);
  assert.equal(output.migrationSlo.passed, true);

  const strict = spawnSync(process.execPath, [cliPath, recoveryExamplePath, '--strict'], {
    cwd: repositoryRoot,
    encoding: 'utf8',
  });
  assert.equal(strict.status, 1);
});
