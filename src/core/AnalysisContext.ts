/**
 * AnalysisContext — everything a visitor needs, injected as a single
 * cohesive object (Dependency Inversion: visitors depend on this
 * abstraction, never on concrete wiring).
 */

import ts from 'typescript';
import { TaintTracker } from './TaintTracker';
import { ElementTypeTracker } from './ElementTypeTracker';
import { ExpressionEvaluator } from './ExpressionEvaluator';
import { SourceRegistry } from '../rules/SourceRegistry';
import { SinkRegistry } from '../rules/SinkRegistry';
import { SanitizerRegistry } from '../rules/SanitizerRegistry';
import { BypassRegistry } from '../rules/BypassRegistry';
import { SuppressionIndex } from '../suppression/SuppressionScanner';
import { Finding } from '../reporting/Finding';

export interface FindingCollector {
  /** Reports a finding; returns false when a suppression directive absorbed it. */
  report(finding: Finding): boolean;
}

export interface AnalysisContext {
  readonly sourceFile: ts.SourceFile;
  readonly taint: TaintTracker;
  readonly elementTypes: ElementTypeTracker;
  readonly evaluator: ExpressionEvaluator;
  readonly sources: SourceRegistry;
  readonly sinks: SinkRegistry;
  readonly sanitizers: SanitizerRegistry;
  readonly bypasses: BypassRegistry;
  readonly suppressions: SuppressionIndex;
  readonly collector: FindingCollector;
  /** Current fixpoint pass number (1-based); sink visitors only run on the final pass. */
  readonly pass: number;
  readonly isFinalPass: boolean;
}
