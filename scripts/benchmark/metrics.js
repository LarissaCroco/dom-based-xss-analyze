#!/usr/bin/env node
/**
 * Cross-references a --json scan report against the // sast-expect-*
 * ground-truth annotations in the scanned sources, and prints the
 * accuracy metrics.
 *
 * WHY THIS EXISTS AS A SCRIPT: the CLI deliberately does not compute or
 * render these metrics — on unannotated code (the common case) they
 * degenerate into a vacuous 100%/0% that reads like a real accuracy
 * measurement (see ARCHITECTURE.md). On annotated code the numbers are
 * real and worth reading, so this mirrors MetricsCollector's exact
 * arithmetic from the outside, over a --json report.
 *
 * Usage:
 *   node scripts/benchmark/metrics.js <scanned_dir> <report.json>
 *
 * <scanned_dir> must be the directory that was passed to the scan, so
 * that annotation keys line up with finding.location.filePath.
 */

const fs = require('fs');
const path = require('path');

const ANALYZABLE = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.vue']);
const IGNORED_DIRS = new Set(['node_modules', 'dist', 'build', '.git', 'coverage', 'out']);
const EXPECT_VULN = /sast-expect-vulnerability/;
const EXPECT_SAFE = /sast-expect-safe/;

const root = process.argv[2];
const reportPath = process.argv[3];

if (!root || !reportPath) {
  console.error('Usage: node scripts/benchmark/metrics.js <scanned_dir> <report.json>');
  process.exit(2);
}

// --- ground truth -----------------------------------------------------
// Keys are paths RELATIVE TO THE SCAN ROOT, because that is the shape the
// analyzer reports (scanning "." at /scan yields "vue/Widget.ts"). Keying
// these differently is a silent failure: every TP becomes an FN and recall
// reads 0% with no error raised anywhere.
const expectedVuln = new Map();
const expectedSafe = new Map();

const add = (map, file, line) => {
  if (!map.has(file)) map.set(file, new Set());
  map.get(file).add(line);
};

const walk = (dir) => {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!IGNORED_DIRS.has(entry.name)) walk(full);
      continue;
    }
    if (!ANALYZABLE.has(path.extname(entry.name))) continue;

    const rel = path.relative(root, full);
    fs.readFileSync(full, 'utf8')
      .split(/\r?\n/)
      .forEach((line, i) => {
        // The annotation refers to the NEXT line: i is 0-based, so the
        // comment sits on line i+1 and marks line i+2.
        const target = i + 2;
        if (EXPECT_VULN.test(line)) add(expectedVuln, rel, target);
        else if (EXPECT_SAFE.test(line)) add(expectedSafe, rel, target);
      });
  }
};
walk(root);

// --- findings ---------------------------------------------------------
const report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
const flagged = new Map();
for (const f of report.findings) add(flagged, f.location.filePath, f.location.line);

// --- cross-reference (mirrors MetricsCollector.computeMetrics) ---------
let tp = 0;
let fn = 0;
const missed = [];
for (const [file, lines] of expectedVuln) {
  for (const line of lines) {
    if (flagged.get(file)?.has(line)) tp++;
    else {
      fn++;
      missed.push(`${file}:${line}`);
    }
  }
}

let fp = 0;
let tn = 0;
const spurious = [];
for (const [file, lines] of expectedSafe) {
  for (const line of lines) {
    if (flagged.get(file)?.has(line)) {
      fp++;
      spurious.push(`${file}:${line} (anotado como seguro)`);
    } else {
      tn++;
    }
  }
}

// A finding on an UNANNOTATED line, in a file that carries ground truth,
// also counts as a false positive. This makes the benchmark demand
// exhaustive annotation: a genuine detection nobody annotated is scored
// against precision.
for (const f of report.findings) {
  const file = f.location.filePath;
  if (!expectedVuln.has(file) && !expectedSafe.has(file)) continue;
  const isTP = expectedVuln.get(file)?.has(f.location.line);
  const isSafe = expectedSafe.get(file)?.has(f.location.line);
  if (!isTP && !isSafe) {
    fp++;
    spurious.push(`${file}:${f.location.line} (sem anotacao) [${f.ruleId}]`);
  }
}

const recall = tp + fn === 0 ? 1 : tp / (tp + fn);
const fpRate = fp + tn === 0 ? 0 : fp / (fp + tn);
const precision = tp + fp === 0 ? 1 : tp / (tp + fp);
const pct = (x) => (x * 100).toFixed(1) + '%';
if (process.argv[4] === '--json') {
  console.log(JSON.stringify({ tp, tn, fp, fn }));
  process.exit(0);
}
console.log('=== Ground truth ===');
console.log(`  linhas anotadas vulneraveis : ${[...expectedVuln.values()].reduce((a, s) => a + s.size, 0)}`);
console.log(`  linhas anotadas seguras     : ${[...expectedSafe.values()].reduce((a, s) => a + s.size, 0)}`);
console.log(`  achados no relatorio        : ${report.findings.length}`);
console.log('\n=== Matriz de confusao ===');
console.log(`  TP ${tp}   FN ${fn}   FP ${fp}   TN ${tn}`);
console.log('\n=== Metricas ===');
console.log(`  Recall (deteccao)      : ${pct(recall)}   TP/(TP+FN)`);
console.log(`  Precisao               : ${pct(precision)}   TP/(TP+FP)`);
console.log(`  Taxa de falso positivo : ${pct(fpRate)}   FP/(FP+TN)`);

if (missed.length) {
  console.log('\n=== Vulnerabilidades nao detectadas (FN) ===');
  missed.forEach((m) => console.log('  ' + m));
}
if (spurious.length) {
  console.log('\n=== Achados espurios (FP) ===');
  spurious.forEach((s) => console.log('  ' + s));
}
if (!missed.length && !spurious.length) console.log('\nSem FN nem FP.');
