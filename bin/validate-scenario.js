#!/usr/bin/env node

import { readFile } from 'node:fs/promises';
import { evaluateTransition, TransitionValidationError } from '../src/index.js';

function parseArgs(argv) {
  const args = [...argv];
  let inputPath = null;
  let strict = false;
  let pretty = true;

  while (args.length > 0) {
    const arg = args.shift();
    if (arg === '--strict' || arg === '--fail-on-not-applied') {
      strict = true;
    } else if (arg === '--compact') {
      pretty = false;
    } else if (arg === '--help' || arg === '-h') {
      return { help: true };
    } else if (inputPath === null) {
      inputPath = arg;
    } else {
      throw new Error(`Unexpected argument: ${arg}`);
    }
  }
  return { inputPath, strict, pretty };
}

function printHelp() {
  process.stdout.write(`Usage: pod-security-transition <scenario.json> [--strict] [--compact]

Evaluates a local Pod security-profile transition scenario.
This command never connects to Kubernetes or a node API.

Options:
  --strict   Exit with code 1 when the requested Localhost transition is not applied.
  --compact   Print compact JSON instead of pretty-printed JSON.
  -h, --help Show this help.
`);
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) {
    printHelp();
    return 0;
  }
  if (!options.inputPath) {
    printHelp();
    return 2;
  }

  const raw = await readFile(options.inputPath, 'utf8');
  let scenario;
  try {
    scenario = JSON.parse(raw);
  } catch (error) {
    throw new TransitionValidationError(`Invalid JSON in ${options.inputPath}: ${error.message}`);
  }

  const result = evaluateTransition(scenario);
  process.stdout.write(`${JSON.stringify(result, null, options.pretty ? 2 : undefined)}\n`);
  if (options.strict && !result.applied) {
    return 1;
  }
  return 0;
}

main().then((exitCode) => {
  process.exitCode = exitCode ?? 0;
}, (error) => {
  if (error instanceof TransitionValidationError) {
    process.stderr.write(`Validation error: ${error.message}\n`);
  } else {
    process.stderr.write(`Error: ${error.message}\n`);
  }
  process.exitCode = 1;
});
