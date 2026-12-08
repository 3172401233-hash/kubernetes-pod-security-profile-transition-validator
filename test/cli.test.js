import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const repositoryRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cliPath = path.join(repositoryRoot, 'bin', 'validate-scenario.js');
const examplePath = path.join(repositoryRoot, 'examples', 'transition-scenario.json');

function runCli(args = []) {
  return spawnSync(process.execPath, [cliPath, examplePath, ...args], {
    cwd: repositoryRoot,
    encoding: 'utf8',
  });
}

test('CLI evaluates the local example without Kubernetes connectivity and prints JSON', () => {
  const result = runCli();

  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, '');
  const output = JSON.parse(result.stdout);
  assert.equal(output.kubernetesConnected, false);
  assert.equal(output.mode, 'local-simulation');
  assert.equal(output.status, 'rolled-back');
  assert.equal(output.rollback.status, 'completed');
  assert.equal(output.containers.length, 2);
});

test('CLI strict mode exits non-zero when the requested Localhost transition is not applied', () => {
  const result = runCli(['--strict']);
  assert.equal(result.status, 1);
  const output = JSON.parse(result.stdout);
  assert.equal(output.applied, false);
  assert.equal(output.status, 'rolled-back');
});

test('CLI help documents the local-only command', () => {
  const result = spawnSync(process.execPath, [cliPath, '--help'], { encoding: 'utf8' });
  assert.equal(result.status, 0);
  assert.match(result.stdout, /never connects to Kubernetes/);
});
