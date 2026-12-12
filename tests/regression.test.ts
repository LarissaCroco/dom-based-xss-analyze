import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';

import expectedFindings from './fixtures/expected-findings.json';

// Resolve the project root from .test-dist/tests/.
const ROOT = path.resolve(__dirname, '../..');

test('preserves baseline findings and benchmark metrics', () => {
  const result = spawnSync(
    process.execPath,
    [path.join(ROOT, 'dist/cli.js'), '.', '--json'],
    {
      cwd: path.join(ROOT, 'examples'),
      encoding: 'utf8',
    },
  );

  assert.ifError(result.error);

  // Exit code 1 indicates that findings were reported.
  assert.equal(result.status, 1, result.stderr);

  const report = JSON.parse(result.stdout);

  assert.deepStrictEqual(report.findings, expectedFindings);

  const tempDir = fs.mkdtempSync(
    path.join(os.tmpdir(), 'xss-regression-')
  );

  try {
    const reportPath = path.join(tempDir, 'report.json');
    fs.writeFileSync(reportPath, result.stdout);

    const metrics = spawnSync(
      process.execPath,
      [
        path.join(ROOT, 'scripts/benchmark/metrics.js'),
        path.join(ROOT, 'examples'),
        reportPath,
        '--json',
      ],
      { encoding: 'utf8' },
    );

    assert.ifError(metrics.error);
    assert.equal(metrics.status, 0, metrics.stderr);

    assert.deepStrictEqual(JSON.parse(metrics.stdout), {
      tp: 26,
      tn: 9,
      fp: 0,
      fn: 0,
    });
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});