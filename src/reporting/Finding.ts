/**
 * Domain model for security findings emitted by the analyzer.
 * Pure data structures — no behavior (Clean Code: separate data from logic).
 */

export enum Severity {
  CRITICAL = 'CRITICAL',
  HIGH = 'HIGH',
  MEDIUM = 'MEDIUM',
  LOW = 'LOW',
}

export enum FindingKind {
  /** Tainted data reaches a DOM sink without sanitization. */
  DOM_XSS = 'DOM_XSS',
  /** Framework security-bypass API invoked with dynamic untrusted data. */
  FRAMEWORK_BYPASS = 'FRAMEWORK_BYPASS',
}

/** Precise source-code coordinates (1-based, human friendly). */
export interface CodeLocation {
  readonly filePath: string;
  readonly line: number;
  readonly column: number;
}

/** Describes where the untrusted data originally entered the program. */
export interface TaintOrigin {
  /** e.g. "location.search", "URLSearchParams.get", "this.$route.query" */
  readonly sourceApi: string;
  readonly location: CodeLocation;
  /** Snippet of the expression that introduced the taint. */
  readonly snippet: string;
}

/** A single potential vulnerability detected by the engine. */
export interface Finding {
  readonly kind: FindingKind;
  readonly severity: Severity;
  /** The dangerous DOM API in use, e.g. "innerHTML", "document.write". */
  readonly sinkApi: string;
  readonly location: CodeLocation;
  /** Snippet of the offending statement. */
  readonly snippet: string;
  /** Provenance chain: where the taint came from. */
  readonly origin: TaintOrigin;
  /** Human-readable explanation of why the alert fired. */
  readonly message: string;
  /** Rule identifier, enables per-rule suppression. */
  readonly ruleId: string;
}

/** Aggregated counters for a whole analysis run. */
export interface AnalysisSummary {
  readonly filesScanned: number;
  readonly totalFindings: number;
  readonly findingsByKind: Readonly<Record<string, number>>;
  readonly findingsBySeverity: Readonly<Record<string, number>>;
  readonly suppressedCount: number;
  readonly sanitizedFlowsCount: number;
  readonly durationMs: number;
}

/** Full result object returned by the Analyzer facade. */
export interface AnalysisResult {
  readonly findings: readonly Finding[];
  readonly summary: AnalysisSummary;
}
