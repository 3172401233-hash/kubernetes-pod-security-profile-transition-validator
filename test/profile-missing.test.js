import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateTransition, seccompAllowsSyscall } from '../src/index.js';
import {
  twoContainerScenario,
  restartEvent,
  rollbackEvent,
} from './helpers/scenario-builder.js';

const INCIDENT_AT = '2026-12-07T01:00:00.000Z';

function scenarioWithoutWorkerSeccomp(events) {
  const scenario = twoContainerScenario({ events });
  scenario.node.profileFiles = scenario.node.profileFiles.filter(
    (file) => !(file.kind === 'seccomp' && file.reference === 'seccomp/worker.json'),
  );
  return scenario;
}

test('missing profile makes the affected container execute with an empty unsafe profile', () => {
  const result = evaluateTransition(scenarioWithoutWorkerSeccomp([restartEvent(INCIDENT_AT)]));

  assert.equal(result.kubernetesConnected, false);
  assert.equal(result.applied, false);
  assert.equal(result.status, 'partial-rollback-required');
  assert.equal(result.node.ready, false);
  const workerNodeProfile = result.node.requestedProfiles.find((profile) => profile.name === 'worker');
  assert.equal(workerNodeProfile.seccomp.status, 'missing');

  assert.equal(result.rollback.required, true);
  assert.equal(result.rollback.status, 'required');
  assert.equal(result.rollback.scope, 'pod');
  assert.equal(result.rollback.target, 'RuntimeDefault');
  assert.deepEqual(result.rollback.containers.map((container) => container.name), ['api', 'worker']);
  for (const container of result.rollback.containers) {
    assert.equal(container.seccomp.type, 'RuntimeDefault');
    assert.equal(container.appArmor.type, 'RuntimeDefault');
  }

  const api = result.containers.find((container) => container.name === 'api');
  const worker = result.containers.find((container) => container.name === 'worker');

  assert.equal(api.status, 'localhost-enforced');
  assert.equal(api.effective.seccomp.type, 'Localhost');
  assert.equal(api.effective.seccomp.ready, true);
  assert.equal(api.effective.appArmor.type, 'Localhost');
  assert.equal(api.effective.appArmor.mode, 'enforce');
  assert.equal(seccompAllowsSyscall(api.effective.seccomp, 'read'), true);
  assert.equal(seccompAllowsSyscall(api.effective.seccomp, 'ptrace'), false);

  assert.equal(worker.status, 'unsafe-empty-profile');
  assert.equal(worker.node.seccomp.status, 'missing');
  assert.equal(worker.effective.seccomp.type, 'Empty');
  assert.equal(worker.effective.seccomp.enforcement, 'none');
  assert.equal(worker.effective.seccomp.analysis.unrestricted, true);
  assert.equal(seccompAllowsSyscall(worker.effective.seccomp, 'ptrace'), true);
  assert.equal(seccompAllowsSyscall(worker.effective.seccomp, 'mount'), true);
  assert.equal(worker.effective.appArmor.type, 'Localhost');

  assert.ok(result.findings.some((finding) => (
    finding.code === 'PROFILE_MISSING'
    && finding.container === 'worker'
    && finding.kind === 'seccomp'
  )));
  assert.ok(result.findings.some((finding) => (
    finding.code === 'EMPTY_PROFILE_UNSAFE'
    && finding.container === 'worker'
  )));
  assert.deepEqual(result.partialSwitch.enforcedContainers, ['api']);
  assert.deepEqual(result.partialSwitch.unsafeContainers, ['worker']);
  assert.deepEqual(result.summary.localhostEnforcedContainers, ['api']);
  assert.deepEqual(result.summary.unsafeContainers, ['worker']);
});

test('rollback followed by Pod restart restores RuntimeDefault in every container', () => {
  const result = evaluateTransition(scenarioWithoutWorkerSeccomp([
    restartEvent(INCIDENT_AT),
    rollbackEvent('2026-12-07T01:01:00.000Z'),
    restartEvent('2026-12-07T01:01:30.000Z', 'Apply rollback by recreating the Pod'),
  ]));

  assert.equal(result.status, 'rolled-back');
  assert.equal(result.applied, false);
  assert.equal(result.rollback.status, 'completed');
  assert.equal(result.rollback.completed, true);
  assert.equal(result.node.ready, false);

  for (const container of result.containers) {
    assert.equal(container.status, 'rolled-back');
    assert.equal(container.effective.seccomp.type, 'RuntimeDefault');
    assert.equal(container.effective.appArmor.type, 'RuntimeDefault');
    assert.equal(container.restart.afterRollback, true);
  }

  assert.ok(result.findings.some((finding) => finding.code === 'ROLLBACK_COMPLETED'));
  const finalRestart = result.timeline.at(-1);
  assert.equal(finalRestart.type, 'pod-restart');
  assert.equal(finalRestart.containers.every((container) => container.status === 'rolled-back'), true);
});
