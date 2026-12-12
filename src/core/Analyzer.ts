/**
 * Analyzer — the facade that wires everything together.
 *
 * Per-file pipeline:
 *   1. Parse the source with the TypeScript Compiler API (JS/TS/JSX/TSX).
 *   2. Scan suppression directives (declarative opt-out).
 *   3. Fixpoint taint passes: TaintPropagationVisitor runs until the
 *      symbol table stabilizes (handles forward references and chained
 *      reassignments regardless of statement order).
 *   4. Final pass: detection visitors (sinks + framework bypasses) fire.
 *
 * The analyzer is a pure diagnostic engine: it NEVER rewrites, fixes or
 * touches the original syntax — alerts only.
 */

import ts from 'typescript';
import * as fs from 'fs';
import * as path from 'path';
import { parse as parseVueSfc } from '@vue/compiler-sfc';
import { AstTraverser } from './AstTraverser';
import { TaintTracker } from './TaintTracker';
import { ElementTypeTracker } from './ElementTypeTracker';
import { ExpressionEvaluator } from './ExpressionEvaluator';
import { AnalysisContext, FindingCollector } from './AnalysisContext';
import { NodeVisitor } from '../visitors/NodeVisitor';
import { TaintPropagationVisitor } from '../visitors/TaintPropagationVisitor';
import { ElementTypeVisitor } from '../visitors/ElementTypeVisitor';
import { SinkDetectionVisitor } from '../visitors/SinkDetectionVisitor';
import { FrameworkBypassVisitor } from '../visitors/FrameworkBypassVisitor';
import { SourceRegistry } from '../rules/SourceRegistry';
import { SinkRegistry } from '../rules/SinkRegistry';
import { SanitizerRegistry } from '../rules/SanitizerRegistry';
import { BypassRegistry } from '../rules/BypassRegistry';
import { SuppressionScanner, SuppressionIndex } from '../suppression/SuppressionScanner';
import { scanVueTemplate } from '../vue/VueTemplateScanner';
import { AnalysisResult, Finding } from '../reporting/Finding';
import { FileCollector } from './FileCollector';

const MAX_FIXPOINT_PASSES = 10;

export interface AnalyzerOptions {
  readonly sources?: SourceRegistry;
  readonly sinks?: SinkRegistry;
  readonly sanitizers?: SanitizerRegistry;
  readonly bypasses?: BypassRegistry;
  /** Extra rule visitors — extensibility hook (Open/Closed). */
  readonly extraVisitors?: readonly NodeVisitor[];
}

class CollectingSink implements FindingCollector {
  readonly findings: Finding[] = [];

  constructor(private readonly ctxProvider: () => AnalysisContext) {}

  report(finding: Finding): boolean {
    const ctx = this.ctxProvider();
    if (ctx.suppressions.shouldSuppress(finding.location.line)) {
      return false; // silenced by // sast-ignore-next-line
    }
    this.findings.push(finding);
    return true;
  }
}

export class Analyzer {
  private readonly sources: SourceRegistry;
  private readonly sinks: SinkRegistry;
  private readonly sanitizers: SanitizerRegistry;
  private readonly bypasses: BypassRegistry;
  private readonly detectionVisitors: readonly NodeVisitor[];
  private readonly suppressionScanner = new SuppressionScanner();
 private readonly fileCollector = new FileCollector();

  constructor(options: AnalyzerOptions = {}) {
    this.sources = options.sources ?? new SourceRegistry();
    this.sinks = options.sinks ?? new SinkRegistry();
    this.sanitizers = options.sanitizers ?? new SanitizerRegistry();
    this.bypasses = options.bypasses ?? new BypassRegistry();
    this.detectionVisitors = [
      new SinkDetectionVisitor(),
      new FrameworkBypassVisitor(),
      ...(options.extraVisitors ?? []),
    ];
  }

  /** Analyzes a directory tree or a single file. `onFile`, if given, fires synchronously right after each file finishes (progress reporting; see cli.ts). */
  analyzePath(targetPath: string, onFile?: (filePath: string, findings: readonly Finding[]) => void): AnalysisResult {
    const files = this.fileCollector.collectFiles(targetPath);
    return this.analyzeFiles(files, onFile);
  }

  analyzeFiles(
    filePaths: readonly string[],
    onFile?: (filePath: string, findings: readonly Finding[]) => void,
  ): AnalysisResult {
    const startedAt = Date.now();
    const allFindings: Finding[] = [];
    let suppressed = 0;
    let sanitizedFlows = 0;

    for (const filePath of filePaths) {
      const fileResult = this.analyzeFile(filePath);
      allFindings.push(...fileResult.findings);
      suppressed += fileResult.suppressedCount;
      sanitizedFlows += fileResult.sanitizedFlowsCount;
      onFile?.(filePath, fileResult.findings);
    }

    return {
      findings: allFindings,
      summary: {
        filesScanned: filePaths.length,
        totalFindings: allFindings.length,
        findingsByKind: this.countBy(allFindings, (f) => f.kind),
        findingsBySeverity: this.countBy(allFindings, (f) => f.severity),
        suppressedCount: suppressed,
        sanitizedFlowsCount: sanitizedFlows,
        durationMs: Date.now() - startedAt,
      },
    };
  }

  /** Also exposed for library consumers analyzing in-memory code. */
  analyzeSource(fileName: string, sourceText: string): {
    findings: Finding[];
    suppressedCount: number;
    sanitizedFlowsCount: number;
  } {
    if (path.extname(fileName) === '.vue') {
      return this.analyzeVueFile(fileName, sourceText);
    }

    const scriptKind = this.scriptKindFor(fileName);
    const sourceFile = ts.createSourceFile(
      fileName,
      sourceText,
      ts.ScriptTarget.Latest,
      /* setParentNodes */ true,
      scriptKind,
    );
    const suppressions = this.suppressionScanner.scan(sourceFile);
    const { findings, taint } = this.runPipeline(sourceFile, suppressions);

    return {
      findings,
      suppressedCount: suppressions.suppressedCount,
      sanitizedFlowsCount: taint.sanitizedFlowsCount,
    };
  }

  /**
   * Vue SFC (.vue) files aren't valid TS/JS as a whole — @vue/compiler-sfc
   * splits them into a <script> block (runs through the exact same
   * pipeline as any other file) and a <template> block (a different AST
   * entirely, handled by VueTemplateScanner using the taint state the
   * <script> pass just computed).
   *
   * Both blocks are padded with leading blank lines equal to their offset
   * within the real file, so every position computed downstream — by the
   * unmodified TS pipeline, and by the template scanner — already lines
   * up with real file line numbers. No manual remapping needed anywhere.
   */
  private analyzeVueFile(fileName: string, sourceText: string): {
    findings: Finding[];
    suppressedCount: number;
    sanitizedFlowsCount: number;
  } {
    const fileLines = sourceText.split(/\r?\n/);
    const suppressions = this.suppressionScanner.scanText(sourceText);
    const { descriptor } = parseVueSfc(sourceText, { filename: fileName });

    const scriptBlock = descriptor.scriptSetup ?? descriptor.script;
    let scriptFindings: Finding[] = [];
    let taint = new TaintTracker();
    if (scriptBlock) {
      const scriptKind = scriptBlock.lang === 'ts' || scriptBlock.lang === 'tsx' ? ts.ScriptKind.TS : ts.ScriptKind.JS;
      const padded = '\n'.repeat(scriptBlock.loc.start.line - 1) + scriptBlock.content;
      const scriptSourceFile = ts.createSourceFile(fileName, padded, ts.ScriptTarget.Latest, true, scriptKind);
      const result = this.runPipeline(scriptSourceFile, suppressions);
      scriptFindings = result.findings;
      taint = result.taint;
    }

    let templateFindings: Finding[] = [];
    if (descriptor.template) {
      const padded = '\n'.repeat(descriptor.template.loc.start.line - 1) + descriptor.template.content;
      templateFindings = scanVueTemplate(fileName, padded, fileLines, taint, this.sources, this.sanitizers).filter(
        (f) => !suppressions.shouldSuppress(f.location.line),
      );
    }

    return {
      findings: [...scriptFindings, ...templateFindings],
      suppressedCount: suppressions.suppressedCount,
      sanitizedFlowsCount: taint.sanitizedFlowsCount,
    };
  }

  /** Shared TS pipeline: fixpoint taint propagation, then detection. Used by both plain files and a Vue SFC's extracted <script> block. */
  private runPipeline(
    sourceFile: ts.SourceFile,
    suppressions: SuppressionIndex,
  ): { findings: Finding[]; taint: TaintTracker } {
    const taint = new TaintTracker();
    const elementTypes = new ElementTypeTracker();
    const evaluator = new ExpressionEvaluator(taint, this.sources, this.sanitizers, sourceFile);

    let currentCtx!: AnalysisContext;
    const collector = new CollectingSink(() => currentCtx);

    const buildCtx = (pass: number, isFinalPass: boolean): AnalysisContext => ({
      sourceFile,
      taint,
      elementTypes,
      evaluator,
      sources: this.sources,
      sinks: this.sinks,
      sanitizers: this.sanitizers,
      bypasses: this.bypasses,
      suppressions,
      collector,
      pass,
      isFinalPass,
    });

    // Phase 1 — fixpoint taint propagation (no findings emitted).
    const propagationTraverser = new AstTraverser()
      .register(new TaintPropagationVisitor())
      .register(new ElementTypeVisitor());
    for (let pass = 1; pass <= MAX_FIXPOINT_PASSES; pass++) {
      currentCtx = buildCtx(pass, false);
      taint.consumeDirtyFlag();
      propagationTraverser.traverse(currentCtx);
      if (!taint.consumeDirtyFlag()) break; // stabilized
    }

    // Phase 2 — detection pass (findings emitted, suppression applied).
    const detectionTraverser = new AstTraverser();
    for (const visitor of this.detectionVisitors) detectionTraverser.register(visitor);
    currentCtx = buildCtx(MAX_FIXPOINT_PASSES + 1, true);
    detectionTraverser.traverse(currentCtx);

    return { findings: collector.findings, taint };
  }

  // ------------------------------------------------------------------

  private analyzeFile(filePath: string) {
    const sourceText = fs.readFileSync(filePath, 'utf8');
    return this.analyzeSource(filePath, sourceText);
  }


  private scriptKindFor(fileName: string): ts.ScriptKind {
    switch (path.extname(fileName)) {
      case '.tsx': return ts.ScriptKind.TSX;
      case '.jsx': return ts.ScriptKind.JSX;
      case '.js':
      case '.mjs':
      case '.cjs': return ts.ScriptKind.JS;
      default: return ts.ScriptKind.TS;
    }
  }

  private countBy(findings: readonly Finding[], key: (f: Finding) => string): Record<string, number> {
    const counts: Record<string, number> = {};
    for (const f of findings) counts[key(f)] = (counts[key(f)] ?? 0) + 1;
    return counts;
  }
}
