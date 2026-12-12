/**
 * MetricsCollector — mathematical cross-referencing of results.
 *
 * Ground truth is declared in the target codebase via annotations:
 *   // sast-expect-vulnerability        (a true vulnerability lives on the next line)
 *   // sast-expect-safe                 (the next line must NOT be flagged)
 *
 * The collector then computes:
 *   True Positives  (TP): expected vulnerability, finding emitted
 *   False Negatives (FN): expected vulnerability, no finding
 *   False Positives (FP): expected safe (or unannotated) line flagged
 *   Detection rate (recall)     = TP / (TP + FN)
 *   False-positive rate         = FP / (FP + TN)      [over annotated safe lines]
 *   Precision                   = TP / (TP + FP)
 */

import * as fs from 'fs';
import { Finding } from './Finding';

interface GroundTruth {
  readonly expectedVulnerableLines: Map<string, Set<number>>;
  readonly expectedSafeLines: Map<string, Set<number>>;
}

export interface MetricsReport {
  readonly truePositives: number;
  readonly falseNegatives: number;
  readonly falsePositives: number;
  readonly trueNegatives: number;
  /** Recall: TP / (TP + FN). */
  readonly detectionRate: number;
  /** FP / (FP + TN) over annotated safe lines. */
  readonly falsePositiveRate: number;
  /** TP / (TP + FP). */
  readonly precision: number;
  readonly missedVulnerabilities: readonly string[];
  readonly spuriousFindings: readonly string[];
}

const EXPECT_VULN = /sast-expect-vulnerability/;
const EXPECT_SAFE = /sast-expect-safe/;

export class MetricsCollector {
  /** Parses ground-truth annotations from the analyzed files. */
  collectGroundTruth(filePaths: readonly string[]): GroundTruth {
    const expectedVulnerableLines = new Map<string, Set<number>>();
    const expectedSafeLines = new Map<string, Set<number>>();

    for (const filePath of filePaths) {
      const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
      lines.forEach((line, i) => {
        const annotatedLine = i + 2; // annotation refers to the NEXT line
        if (EXPECT_VULN.test(line)) {
          this.getOrInit(expectedVulnerableLines, filePath).add(annotatedLine);
        } else if (EXPECT_SAFE.test(line)) {
          this.getOrInit(expectedSafeLines, filePath).add(annotatedLine);
        }
      });
    }
    return { expectedVulnerableLines, expectedSafeLines };
  }

  computeMetrics(findings: readonly Finding[], truth: GroundTruth): MetricsReport {
    const flagged = new Map<string, Set<number>>();
    for (const f of findings) {
      this.getOrInit(flagged, f.location.filePath).add(f.location.line);
    }

    let tp = 0;
    let fn = 0;
    const missed: string[] = [];
    for (const [file, lines] of truth.expectedVulnerableLines) {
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
    const spurious: string[] = [];
    for (const [file, lines] of truth.expectedSafeLines) {
      for (const line of lines) {
        if (flagged.get(file)?.has(line)) {
          fp++;
          spurious.push(`${file}:${line}`);
        } else {
          tn++;
        }
      }
    }

    // Findings on lines with no annotation at all also count as FP candidates
    // only when ground truth exists for the file (benchmark mode).
    for (const f of findings) {
      const file = f.location.filePath;
      const hasTruth =
        truth.expectedVulnerableLines.has(file) || truth.expectedSafeLines.has(file);
      if (!hasTruth) continue;
      const isTP = truth.expectedVulnerableLines.get(file)?.has(f.location.line);
      const isAnnotatedSafe = truth.expectedSafeLines.get(file)?.has(f.location.line);
      if (!isTP && !isAnnotatedSafe) {
        fp++;
        spurious.push(`${file}:${f.location.line} (unannotated)`);
      }
    }

    const detectionRate = tp + fn === 0 ? 1 : tp / (tp + fn);
    const falsePositiveRate = fp + tn === 0 ? 0 : fp / (fp + tn);
    const precision = tp + fp === 0 ? 1 : tp / (tp + fp);

    return {
      truePositives: tp,
      falseNegatives: fn,
      falsePositives: fp,
      trueNegatives: tn,
      detectionRate,
      falsePositiveRate,
      precision,
      missedVulnerabilities: missed,
      spuriousFindings: spurious,
    };
  }

  private getOrInit(map: Map<string, Set<number>>, key: string): Set<number> {
    let set = map.get(key);
    if (!set) {
      set = new Set();
      map.set(key, set);
    }
    return set;
  }
}
