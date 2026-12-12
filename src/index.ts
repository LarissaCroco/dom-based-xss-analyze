/**
 * @sast/xss-analyzer — public API surface.
 */

export { Analyzer, AnalyzerOptions } from './core/Analyzer';
export { AstTraverser } from './core/AstTraverser';
export { TaintTracker, TaintState, TaintRecord } from './core/TaintTracker';
export { ElementTypeTracker } from './core/ElementTypeTracker';
export { ExpressionEvaluator, Evaluation } from './core/ExpressionEvaluator';
export { AnalysisContext, FindingCollector } from './core/AnalysisContext';

export { NodeVisitor } from './visitors/NodeVisitor';
export { TaintPropagationVisitor } from './visitors/TaintPropagationVisitor';
export { ElementTypeVisitor } from './visitors/ElementTypeVisitor';
export { SinkDetectionVisitor } from './visitors/SinkDetectionVisitor';
export { FrameworkBypassVisitor } from './visitors/FrameworkBypassVisitor';

export { SourceRegistry, SourceRule } from './rules/SourceRegistry';
export { SinkRegistry, SinkRule } from './rules/SinkRegistry';
export { SanitizerRegistry, SanitizerRule } from './rules/SanitizerRegistry';
export { BypassRegistry, BypassRule } from './rules/BypassRegistry';

export { SuppressionScanner, SuppressionIndex } from './suppression/SuppressionScanner';

export {
  Finding,
  FindingKind,
  Severity,
  CodeLocation,
  TaintOrigin,
  AnalysisResult,
  AnalysisSummary,
} from './reporting/Finding';
export { Reporter, ConsoleReporter, JsonReporter } from './reporting/Reporter';
export { MetricsCollector, MetricsReport } from './reporting/MetricsCollector';
