/**
 * VueTemplateScanner — detects `v-html="expr"` in a Vue SFC `<template>`
 * block and cross-references `expr` against the taint state already
 * computed for the same file's `<script>` block.
 *
 * This is deliberately NOT a NodeVisitor: it walks a completely different
 * AST (Vue's template AST from @vue/compiler-dom), not the TypeScript
 * Compiler API tree the rest of the engine operates on. It's the Vue
 * counterpart to FrameworkBypassVisitor (React's dangerouslySetInnerHTML,
 * Angular's bypassSecurityTrustHtml) — same taint-based policy, applied
 * to a different templating mechanism.
 */

import ts from 'typescript';
import { compileTemplate } from '@vue/compiler-sfc';
import { NodeTypes } from '@vue/compiler-dom';
import { ExpressionEvaluator } from '../core/ExpressionEvaluator';
import { TaintTracker, TaintState } from '../core/TaintTracker';
import { SourceRegistry } from '../rules/SourceRegistry';
import { SanitizerRegistry } from '../rules/SanitizerRegistry';
import { Finding, FindingKind, Severity } from '../reporting/Finding';

/**
 * Marks a location as having come from evaluating the template expression
 * fragment in isolation (see the fallback note in checkVHtml below), never
 * a real file — used purely to detect that case, never shown to the user.
 */
const FRAGMENT_MARKER = '\0vue-template-expr';

export function scanVueTemplate(
  filePath: string,
  templateContentPadded: string,
  fileLines: readonly string[],
  taint: TaintTracker,
  sources: SourceRegistry,
  sanitizers: SanitizerRegistry,
): Finding[] {
  const findings: Finding[] = [];
  let ast;
  try {
    ast = compileTemplate({ source: templateContentPadded, filename: filePath, id: 'sast-xss' }).ast;
  } catch {
    return findings; // malformed template — stay silent rather than crash the whole scan
  }
  if (!ast) return findings;

  const walk = (node: unknown): void => {
    const n = node as { props?: unknown[]; children?: unknown[] } | undefined;
    if (!n) return;
    if (n.props) {
      for (const prop of n.props as Array<{
        type: number;
        name?: string;
        exp?: { loc: { start: { line: number; column: number }; source: string } };
      }>) {
        if (prop.type === NodeTypes.DIRECTIVE && prop.name === 'html' && prop.exp?.loc?.source) {
          const finding = checkVHtml(prop.exp.loc, filePath, fileLines, taint, sources, sanitizers);
          if (finding) findings.push(finding);
        }
      }
    }
    if (n.children) for (const child of n.children) walk(child);
  };
  walk(ast);
  return findings;
}

function checkVHtml(
  loc: { start: { line: number; column: number }; source: string },
  filePath: string,
  fileLines: readonly string[],
  taint: TaintTracker,
  sources: SourceRegistry,
  sanitizers: SanitizerRegistry,
): Finding | undefined {
  const fragmentSf = ts.createSourceFile(FRAGMENT_MARKER, `(${loc.source});`, ts.ScriptTarget.Latest, true);
  const stmt = fragmentSf.statements[0];
  if (!stmt || !ts.isExpressionStatement(stmt)) return undefined;
  let expr = stmt.expression;
  if (ts.isParenthesizedExpression(expr)) expr = expr.expression;

  // Reuses the exact same taint/sanitizer-aware evaluation as every other
  // sink in the engine — so `v-html="DOMPurify.sanitize(bio)"` is
  // correctly recognized as SANITIZED, not flagged.
  const evaluator = new ExpressionEvaluator(taint, sources, sanitizers, fragmentSf);
  const evaluation = evaluator.evaluate(expr);
  if (evaluation.state !== TaintState.TAINTED) return undefined;

  const directiveLine = loc.start.line;
  const directiveColumn = loc.start.column;
  const snippet = (fileLines[directiveLine - 1] ?? '').trim();

  let origin = evaluation.origin!;
  if (origin.location.filePath === FRAGMENT_MARKER) {
    // The tainted value came from a source referenced directly inside the
    // template expression (e.g. `v-html="location.hash"`, no script
    // variable in between) — the evaluator computed a position inside the
    // throwaway `(expr);` wrapper, which is meaningless outside it. Point
    // at the v-html binding itself instead: still accurate, just less
    // granular than a script-side origin would be.
    origin = {
      ...origin,
      location: { filePath, line: directiveLine, column: directiveColumn },
      snippet,
    };
  }

  return {
    kind: FindingKind.FRAMEWORK_BYPASS,
    severity: Severity.CRITICAL,
    sinkApi: 'v-html',
    ruleId: 'vue.v-html',
    location: { filePath, line: directiveLine, column: directiveColumn },
    snippet,
    origin,
    message:
      `v-html receives untrusted data from ${origin.sourceApi} without sanitization. ` +
      `Sanitize with DOMPurify.sanitize()/sanitize-html or use safe DOM APIs (v-text/{{ }}).`,
  };
}
