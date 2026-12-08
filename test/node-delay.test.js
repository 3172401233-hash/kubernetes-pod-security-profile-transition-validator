import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateTransition, seccompAllowsSyscall } from '../src/index.js';
import {
  twoContainerScenario,
  restartEvent,
  rollbackEvent,
  seccompProfile,
} from './helpers/scenario-builder.js';

const BASE_TIME = Date.parse('2026-12-07T01:00:00.000Z');
const RESTART_BEFORE_SYNC = new Date(BASE_TIME + 10_000).toISOString();
const SYNC_COMPLETED = new Date(BASE_TIME + 80_000).toISOString();
const RESTART_AFTER_SYNC = new Date(BASE_TIME + 90_000).toISOString();
const ROLLBACK_AT = new Date(BASE_TIME + 100_000).toISOString();
const ROLLBACK_RESTART_AT = new Date(BASE_TIME + 110_000).toISOString();

function scenarioWithDelayedWorkerSeccomp(events) {
  const scenario = twoContainerScenario({ events });
  scenario.node.profileFiles = scenario.node.profileFiles.filter(
    (file) => !(file.kind === 'seccomp' && file.reference === 'seccomp/worker.json'),
  );
  return scenario;
}

test('early Pod restart during node profile delay uses an empty profile and is not applied', () => {
  const result = evaluateTransition(
    scenarioWithDelayedWorkerSeccomp([restartEvent(RESTART_BEFORE_SYNC)]),
  );
  const earlyRestart = result.timeline[0];
  const worker = earlyRestart.containers.find((container) => container.name === 'worker');

  assert.equal(result.applied, false);
  assert.equal(result.status, 'partial-rollback-required');
  assert.equal(worker.node.seccomp.status, 'missing');
  assert.equal(worker.effective.seccomp.type, 'Empty');
  assert.equal(worker.effective.seccomp.analysis.unrestricted, true);
  assert.ok(worker.effective.seccomp.analysis.dangerousSyscallsAllowed.includes('ptrace'));
});

test('delayed profile synchronization resolves a later restart but the earlier partial switch still requires rollback', () => {
  const events = [
    restartEvent(RESTART_BEFORE_SYNC),
    {
      type: 'profile-synced',
      at: SYNC_COMPLETED,
      kind: 'seccomp',
      profile: 'seccomp/worker.json',
      path: '/var/lib/kubelet/seccomp/seccomp/worker.json',
      content: seccompProfile(),
    },
    restartEvent(RESTART_AFTER_SYNC, 'Restart after delayed node synchronization'),
  ];
  const result = evaluateTransition(scenarioWithDelayedWorkerSeccomp(events));
  const restartRecords = result.timeline.filter((record) => record.type === 'pod-restart');
  const syncRecord = result.timeline.find((record) => record.type === 'profile-synced');
  const firstWorker = restartRecords[0].containers.find((container) => container.name === 'worker');
  const secondWorker = restartRecords[1].containers.find((container) => container.name === 'worker');
  const secondApi = restartRecords[1].containers.find((container) => container.name === 'api');

  assert.equal(restartRecords.length, 2);
  assert.equal(syncRecord.atMs - restartRecords[0].atMs, 70_000);
  assert.equal(firstWorker.effective.seccomp.type, 'Empty');
  assert.equal(secondWorker.node.seccomp.status, 'ready');
  assert.equal(secondWorker.effective.seccomp.type, 'Localhost');
  assert.equal(seccompAllowsSyscall(secondWorker.effective.seccomp, 'read'), true);
  assert.equal(seccompAllowsSyscall(secondWorker.effective.seccomp, 'ptrace'), false);
  assert.equal(secondApi.effective.seccomp.type, 'Localhost');
  assert.deepEqual(result.summary.localhostEnforcedContainers, ['api', 'worker']);

  assert.equal(result.applied, false);
  assert.equal(result.rollback.required, true);
  assert.equal(result.partialSwitch.detected, true);
  assert.deepEqual(result.partialSwitch.unsafeContainers, ['worker']);
});

test('rollback after a delayed-sync incident returns the whole Pod to RuntimeDefault', () => {
  const result = evaluateTransition(scenarioWithDelayedWorkerSeccomp([
    restartEvent(RESTART_BEFORE_SYNC),
    {
      type: 'profile-synced',
      at: SYNC_COMPLETED,
      kind: 'seccomp',
      profile: 'seccomp/worker.json',
      content: seccompProfile(),
    },
    restartEvent(RESTART_AFTER_SYNC),
    rollbackEvent(ROLLBACK_AT),
    restartEvent(ROLLBACK_RESTART_AT, 'Rollback restart after delayed transition incident'),
  ]));

  assert.equal(result.status, 'rolled-back');
  assert.equal(result.rollback.status, 'completed');
  assert.equal(result.applied, false);
  for (const container of result.containers) {
    assert.equal(container.effective.seccomp.type, 'RuntimeDefault');
    assert.equal(container.effective.appArmor.type, 'RuntimeDefault');
  }
  const finalRestart = result.timeline.filter((record) => record.type === 'pod-restart').at(-1);
  assert.equal(finalRestart.atMs, Date.parse(ROLLBACK_RESTART_AT));
  assert.equal(finalRestart.containers.every((container) => container.status === 'rolled-back'), true);
});
