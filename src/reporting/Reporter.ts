/**
 * Reporters — output layer, decoupled from the engine via the Reporter
 * interface (Interface Segregation + Dependency Inversion).
 */

import { AnalysisResult, Finding, Severity } from './Finding';
import { colorizer, supportsColor, ColorName } from '../cli/colors';

export interface Reporter {
  report(result: AnalysisResult): void;
}

// ---------------------------------------------------------------------
// Console reporter — high-clarity terminal alerts
// ---------------------------------------------------------------------

/** Worst-first, so the summary breakdown always reads top-to-bottom by risk regardless of scan order. */
const SEVERITY_ORDER: readonly string[] = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW];

const SEVERITY_COLOR: Readonly<Record<string, ColorName>> = {
  [Severity.CRITICAL]: 'red',
  [Severity.HIGH]: 'yellow',
  [Severity.MEDIUM]: 'blue',
  [Severity.LOW]: 'gray',
};

function bySeverityRank([a]: [string, number], [b]: [string, number]): number {
  const rank = (s: string): number => {
    const i = SEVERITY_ORDER.indexOf(s);
    return i === -1 ? SEVERITY_ORDER.length : i;
  };
  return rank(a) - rank(b);
}

export class ConsoleReporter implements Reporter {
  private readonly c: (name: ColorName, text: string) => string;

  constructor(useColor: boolean = supportsColor()) {
    this.c = colorizer(useColor);
  }

  report(result: AnalysisResult): void {
    const { findings, summary } = result;

    for (const finding of findings) {
      this.printFinding(finding);
    }

    const line = '─'.repeat(64);
    this.out(`\n${line}`);
    this.out(`${this.c('bold', 'SAST XSS Analysis Summary')}`);
    this.out(`${line}`);
    if (summary.totalFindings === 0) {
      this.out(`  ${this.c('green', '✔ Nenhuma vulnerabilidade encontrada.')}`);
      this.out(`${line}`);
    }
    this.out(`  Files scanned ............ ${summary.filesScanned}`);
    this.out(`  Potential vulnerabilities  ${this.c(summary.totalFindings > 0 ? 'red' : 'green', String(summary.totalFindings))}`);
    for (const [kind, count] of Object.entries(summary.findingsByKind)) {
      this.out(`    · ${kind.padEnd(20)} ${count}`);
    }
    for (const [sev, count] of Object.entries(summary.findingsBySeverity).sort(bySeverityRank)) {
      const color = SEVERITY_COLOR[sev] ?? 'gray';
      this.out(`    · severity ${this.c(color, sev.padEnd(11))} ${count}`);
    }
    this.out(`  Suppressed (opt-out) ..... ${summary.suppressedCount}`);
    this.out(`  Sanitized flows (untaint)  ${summary.sanitizedFlowsCount}`);
    this.out(`  Duration ................. ${summary.durationMs} ms`);
    this.out(`${line}\n`);
  }

  private printFinding(f: Finding): void {
    const sevColor: ColorName = SEVERITY_COLOR[f.severity] ?? 'gray';
    this.out('');
    this.out(`${this.c(sevColor, `■ [${f.severity}] ${f.kind}`)} ${this.c('gray', `(${f.ruleId})`)}`);
    this.out(`  ${this.c('bold', 'File:')}   ${f.location.filePath}:${f.location.line}:${f.location.column}`);
    this.out(`  ${this.c('bold', 'Sink:')}   ${this.c('cyan', f.sinkApi)}`);
    this.out(`  ${this.c('bold', 'Code:')}   ${f.snippet}`);
    this.out(`  ${this.c('bold', 'Source:')} ${f.origin.sourceApi} @ line ${f.origin.location.line} ${this.c('gray', `(${f.origin.snippet})`)}`);
    this.out(`  ${this.c('bold', 'Why:')}    ${f.message}`);
  }

  private out(text: string): void {
    // eslint-disable-next-line no-console
    console.log(text);
  }
}

// ---------------------------------------------------------------------
// JSON reporter — machine-readable output for metric cross-referencing
// ---------------------------------------------------------------------

export class JsonReporter implements Reporter {
  constructor(private readonly sink: (json: string) => void = (j) => console.log(j)) {}

  report(result: AnalysisResult): void {
    this.sink(JSON.stringify(result, null, 2));
  }
}
