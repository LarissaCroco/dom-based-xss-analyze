#!/usr/bin/env node
/**
 * sast-xss CLI
 *
 *   sast-xss [path] [--json]
 *
 *   path       File or directory to scan. Defaults to the current
 *              working directory (".") when omitted.
 *
 *   --json     Machine-readable output (for CI pipelines).
 *
 * Fully local: the CLI reads the target files, prints the report, and
 * exits. It opens no network connection, collects no data, writes no
 * state outside what the user explicitly redirects, and never prompts.
 *
 * The ground-truth cross-reference (recall / false-positive rate, from
 * // sast-expect-vulnerability and // sast-expect-safe annotations) is
 * deliberately not part of the CLI: on code with no annotations — the
 * common case — it degenerates into the vacuous "nothing to compare
 * against" default (100%/0%), which would read as a real accuracy
 * measurement. Use MetricsCollector as a library, or
 * scripts/benchmark/metrics.js over a --json report, to get those
 * numbers on annotated code.
 */

import * as fs from 'fs';
import * as path from 'path';
import { Analyzer } from './core/Analyzer';
import { ConsoleReporter, JsonReporter } from './reporting/Reporter';
import { Finding } from './reporting/Finding';
import { badge, supportsColor } from './cli/colors';

function main(argv: readonly string[]): number {
  const args = argv.slice(2);
  const flags = new Set(args.filter((a) => a.startsWith('--')));
  const rawTarget = args.find((a) => !a.startsWith('--')) ?? '.';

  // Normalized to match how ts.createSourceFile() normalizes fileName
  // internally (e.g. strips "./"), so finding.location.filePath always
  // agrees with the path the user passed in.
  const target = path.normalize(rawTarget);

  if (!fs.existsSync(target)) {
    console.error(`Path not found: ${target}`);
    return 2;
  }

  const showProgress = !flags.has('--json');
  const useColor = supportsColor();
  const analyzer = new Analyzer();
  const result = analyzer.analyzePath(
    target,
    showProgress ? (filePath, findings) => printFileTag(filePath, findings, useColor) : undefined,
  );

  const reporter = flags.has('--json') ? new JsonReporter() : new ConsoleReporter();
  reporter.report(result);

  return result.findings.length > 0 ? 1 : 0;
}

/**
 * One line per file as the (synchronous) analysis pass reaches it — a Jest
 * `PASS`/`FAIL`-style progress feed instead of one opaque "analisando..."
 * line for the whole run. Printed as each file finishes, so on a real
 * terminal it scrolls by live; on a piped/CI log it's just a plain,
 * greppable line per file either way.
 */
function printFileTag(filePath: string, findings: readonly Finding[], useColor: boolean): void {
  const relPath = path.relative(process.cwd(), filePath) || filePath;
  const tag = findings.length === 0 ? badge(useColor, 'pass', 'OK') : badge(useColor, 'fail', 'VULN');
  const suffix = findings.length > 0 ? `  ${findings.length} achado${findings.length > 1 ? 's' : ''}` : '';
  console.log(`${tag} ${relPath}${suffix}`);
}

process.exit(main(process.argv));
