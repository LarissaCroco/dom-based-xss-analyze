#!/usr/bin/env node
/**
 * Consolidates the per-project report.json files produced by
 * run-corpus.sh into summary.json + summary.csv.
 *
 * Usage:
 *   node scripts/corpus/summarize.js [results_dir]
 *
 * Runs on the host over already-generated JSON — it never touches the
 * corpus itself, so it needs no container.
 */

const fs = require('fs');
const path = require('path');

const RESULTS =
  process.argv[2] ??
  process.env.RESULTS_DIR ??
  path.join(require('os').homedir(), 'xss-analyze-container/xss-tests/results');

if (!fs.existsSync(RESULTS)) {
  console.error(`Results directory not found: ${RESULTS}`);
  process.exit(2);
}

const rows = [];
const allSeverities = new Set();
const allRules = new Set();

for (const name of fs.readdirSync(RESULTS).sort()) {
  const reportPath = path.join(RESULTS, name, 'report.json');
  if (!fs.existsSync(reportPath)) continue;

  let report;
  try {
    report = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
  } catch (err) {
    // A truncated report means that project's scan died mid-write; skip
    // it loudly rather than aborting the whole consolidation.
    console.error(`[SKIP] ${name}: invalid report.json (${err.message})`);
    continue;
  }

  const s = report.summary;

  // Per-rule counts only exist in the findings list, not in the summary.
  const byRule = {};
  for (const f of report.findings) {
    byRule[f.ruleId] = (byRule[f.ruleId] ?? 0) + 1;
    allRules.add(f.ruleId);
  }
  Object.keys(s.findingsBySeverity ?? {}).forEach((k) => allSeverities.add(k));

  rows.push({
    projeto: name,
    filesScanned: s.filesScanned,
    totalFindings: s.totalFindings,
    findingsBySeverity: s.findingsBySeverity ?? {},
    findingsByKind: s.findingsByKind ?? {},
    findingsByRule: byRule,
    suppressedCount: s.suppressedCount,
    sanitizedFlowsCount: s.sanitizedFlowsCount,
    durationMs: s.durationMs,
    // How concentrated the findings are: 16 findings in 1 file reads very
    // differently from 16 findings spread across 16 files.
    arquivosAfetados: new Set(report.findings.map((f) => f.location.filePath)).size,
  });
}

if (rows.length === 0) {
  console.error(`No report.json found under ${RESULTS}. Run run-corpus.sh first.`);
  process.exit(1);
}

const totals = rows.reduce(
  (acc, r) => ({
    filesScanned: acc.filesScanned + r.filesScanned,
    totalFindings: acc.totalFindings + r.totalFindings,
    suppressedCount: acc.suppressedCount + r.suppressedCount,
    sanitizedFlowsCount: acc.sanitizedFlowsCount + r.sanitizedFlowsCount,
    durationMs: acc.durationMs + r.durationMs,
  }),
  { filesScanned: 0, totalFindings: 0, suppressedCount: 0, sanitizedFlowsCount: 0, durationMs: 0 },
);

fs.writeFileSync(
  path.join(RESULTS, 'summary.json'),
  JSON.stringify({ geradoEm: new Date().toISOString(), projetos: rows, totais: totals }, null, 2),
);

// Fixed columns plus one column per severity actually present in the run,
// so the CSV never carries empty columns for severities nothing hit.
const sevCols = [...allSeverities].sort();
const header = [
  'projeto',
  'arquivos_escaneados',
  'total_achados',
  'arquivos_afetados',
  ...sevCols.map((s) => `sev_${s}`),
  'suprimidos',
  'fluxos_sanitizados',
  'duracao_ms',
];

const lines = [header.join(',')];
for (const r of rows) {
  lines.push(
    [
      r.projeto,
      r.filesScanned,
      r.totalFindings,
      r.arquivosAfetados,
      ...sevCols.map((s) => r.findingsBySeverity[s] ?? 0),
      r.suppressedCount,
      r.sanitizedFlowsCount,
      r.durationMs,
    ].join(','),
  );
}
lines.push(
  [
    'TOTAL',
    totals.filesScanned,
    totals.totalFindings,
    rows.reduce((a, r) => a + r.arquivosAfetados, 0),
    ...sevCols.map((s) => rows.reduce((a, r) => a + (r.findingsBySeverity[s] ?? 0), 0)),
    totals.suppressedCount,
    totals.sanitizedFlowsCount,
    totals.durationMs,
  ].join(','),
);

fs.writeFileSync(path.join(RESULTS, 'summary.csv'), lines.join('\n') + '\n');

console.log(lines.join('\n'));
console.log(`\nRules triggered: ${[...allRules].sort().join(', ') || '(none)'}`);
