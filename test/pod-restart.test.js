import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateTransition } from '../src/index.js';
import {
  twoContainerScenario,
  restartEvent,
  rollbackEvent,
} from './helpers/scenario-builder.js';

const FIRST_RESTART = '2026-12-07T02:00:00.000Z';
const ROLLBACK_AT = '2026-12-07T02:05:00.000Z';
const ROLLBACK_RESTART = '2026-12-07T02:05:30.000Z';

test('a synchronized Pod restart computes Localhost execution for every container', () => {
  const result = evaluateTransition(twoContainerScenario({
    events: [restartEvent(FIRST_RESTART)],
  }));

  assert.equal(result.applied, true);
  assert.equal(result.status, 'applied');
  assert.equal(result.rollback.required, false);
  assert.equal(result.node.ready, true);
  assert.ok(result.node.requestedProfiles.every((profile) => profile.seccomp.ready && profile.appArmor.ready));
  assert.equal(result.summary.restartCount, 1);
  assert.deepEqual(result.summary.localhostEnforcedContainers, ['api', 'worker']);

  for (const container of result.containers) {
    assert.equal(container.restart.observed, true);
    assert.equal(container.restart.at, FIRST_RESTART);
    assert.equal(container.status, 'localhost-enforced');
    assert.equal(container.effective.seccomp.type, 'Localhost');
    assert.equal(container.effective.seccomp.enforcement, 'seccomp-filter');
    assert.equal(container.effective.appArmor.type, 'Localhost');
    assert.equal(container.effective.appArmor.enforcement, 'apparmor-enforce');
    assert.equal(container.node.seccomp.status, 'ready');
    assert.equal(container.node.appArmor.status, 'ready');
  }
});

test('a restart after rollback replaces prior Localhost and empty profiles with RuntimeDefault', () => {
  const scenario = twoContainerScenario({
    events: [
      restartEvent(FIRST_RESTART, 'Recreate Pod after switching to Localhost'),
      rollbackEvent(ROLLBACK_AT, 'Operator rolls back the incompatible profile transition'),
      restartEvent(ROLLBACK_RESTART, 'Recreate Pod with RuntimeDefault profiles'),
    ],
  });
  scenario.node.profileFiles = scenario.node.profileFiles.filter(
    (file) => !(file.kind === 'seccomp' && file.reference === 'seccomp/worker.json'),
  );

  const result = evaluateTransition(scenario);
  const firstRestart = result.timeline.find((record) => record.sequence === 0);
  const rollbackTimeline = result.timeline.find((record) => record.type === 'rollback');
  const finalRestart = result.timeline.find((record) => record.sequence === 2);

  assert.equal(firstRestart.containers.find((container) => container.name === 'worker').effective.seccomp.type, 'Empty');
  assert.equal(rollbackTimeline.target, 'RuntimeDefault');
  assert.equal(finalRestart.containers.every((container) => container.restart.afterRollback), true);
  assert.equal(
    finalRestart.containers.every((container) => (
      container.effective.seccomp.type === 'RuntimeDefault'
      && container.effective.appArmor.type === 'RuntimeDefault'
    )),
    true,
  );

  assert.equal(result.status, 'rolled-back');
  assert.equal(result.applied, false);
  assert.equal(result.rollback.status, 'completed');
  assert.deepEqual(result.containers.map((container) => container.status), [
    'rolled-back',
    'rolled-back',
  ]);
});

test('restart events preserve event order when timestamps are absent', () => {
  const scenario = twoContainerScenario({
    events: [
      { type: 'pod-restart', reason: 'first recreate' },
      { type: 'rollback', reason: 'rollback without timestamp' },
      { type: 'pod-restart', reason: 'second recreate' },
    ],
  });
  const result = evaluateTransition(scenario);

  assert.equal(result.status, 'rolled-back');
  assert.equal(result.rollback.status, 'completed');
  assert.equal(result.timeline[0].sequence, 0);
  assert.equal(result.timeline[1].type, 'rollback');
  assert.equal(result.timeline[2].sequence, 2);
});
