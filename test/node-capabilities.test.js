import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateTransition } from '../src/index.js';
import { twoContainerScenario, restartEvent } from './helpers/scenario-builder.js';

test('insufficient node AppArmor capability prevents applying Localhost and triggers Pod rollback', () => {
  const scenario = twoContainerScenario({
    events: [restartEvent('2026-12-07T03:00:00.000Z')],
  });
  scenario.node.runtime.appArmor = {
    enabled: false,
    available: false,
    supportsRuntimeDefault: false,
    supportsLocalhost: false,
  };

  const result = evaluateTransition(scenario);

  assert.equal(result.node.capabilities.appArmor.enabled, false);
  assert.equal(result.applied, false);
  assert.equal(result.rollback.required, true);
  assert.equal(result.rollback.target, 'RuntimeDefault');
  assert.ok(result.findings.some((finding) => (
    finding.code === 'CAPABILITY_UNSUPPORTED' && finding.scope === 'node' && finding.kind === 'appArmor'
  )));
  for (const container of result.containers) {
    assert.equal(container.node.appArmor.status, 'capability-unsupported');
    assert.equal(container.effective.appArmor.type, 'Unavailable');
    assert.equal(container.effective.appArmor.ready, false);
  }
});

test('disabled Seccomp Localhost support cannot mark the transition applied', () => {
  const scenario = twoContainerScenario({
    events: [restartEvent('2026-12-07T03:01:00.000Z')],
  });
  scenario.node.runtime.seccomp = {
    enabled: true,
    supportsRuntimeDefault: true,
    supportsLocalhost: false,
  };

  const result = evaluateTransition(scenario);

  assert.equal(result.applied, false);
  assert.equal(result.node.ready, false);
  assert.ok(result.findings.some((finding) => (
    finding.code === 'CAPABILITY_UNSUPPORTED' && finding.scope === 'node' && finding.kind === 'seccomp'
  )));
  assert.equal(result.containers[0].effective.seccomp.type, 'Unavailable');
  assert.equal(result.rollback.containers.every((container) => container.seccomp.type === 'RuntimeDefault'), true);
});
