/**
 * FrameworkBypassVisitor — native security-bypass APIs, treated with
 * extreme caution as required by the specification:
 *
 *   Angular `bypassSecurityTrustHtml(arg)`:
 *     - arg is a hardcoded string literal        -> SAFE (no alert)
 *     - arg was previously sanitized (untainted) -> SAFE (no alert)
 *     - arg flows from a dynamic untrusted source-> CRITICAL alert kept
 *
 *   React JSX `dangerouslySetInnerHTML={{ __html: value }}` follows the
 *   same taint-based policy.
 */

import ts from 'typescript';
import { NodeVisitor } from './NodeVisitor';
import { AnalysisContext } from '../core/AnalysisContext';
import { TaintState } from '../core/TaintTracker';
import { FindingKind, Severity } from '../reporting/Finding';
import { REACT_DANGEROUS_PROP, REACT_DANGEROUS_KEY } from '../rules/BypassRegistry';
import { locationOf, snippetOf } from '../core/AstUtils';

export class FrameworkBypassVisitor implements NodeVisitor {
  readonly name = 'framework-bypass';

  visitCall(node: ts.CallExpression, ctx: AnalysisContext): void {
    if (!ctx.isFinalPass) return;
    if (!ts.isPropertyAccessExpression(node.expression)) return;

    const rule = ctx.bypasses.match(node.expression.name.text);
    if (!rule) return;

    const arg = node.arguments[0];
    if (!arg) return;

    const evaluation = ctx.evaluator.evaluate(arg);

    // Exact policy: literal or previously-decontaminated argument => safe.
    if (
      evaluation.state === TaintState.SAFE_LITERAL ||
      evaluation.state === TaintState.SANITIZED
    ) {
      return;
    }

    if (evaluation.state === TaintState.TAINTED) {
      const origin = evaluation.origin!;
      ctx.collector.report({
        kind: FindingKind.FRAMEWORK_BYPASS,
        severity: rule.severity,
        sinkApi: rule.apiLabel,
        ruleId: rule.id,
        location: locationOf(node, ctx.sourceFile),
        snippet: snippetOf(node, ctx.sourceFile),
        origin,
        message:
          `${rule.apiLabel} disables the framework's built-in XSS protection and receives ` +
          `dynamic untrusted data from ${origin.sourceApi}. Sanitize the value first or remove the bypass.`,
      });
    }
    // UNKNOWN dynamic values: stay quiet to control false positives —
    // the uninterrupted source-to-sink taint condition was not proven.
  }

  /** React: <div dangerouslySetInnerHTML={{ __html: tainted }} /> */
  visitJsxAttribute(node: ts.JsxAttribute, ctx: AnalysisContext): void {
    if (!ctx.isFinalPass) return;
    if (!ts.isIdentifier(node.name) || node.name.text !== REACT_DANGEROUS_PROP) return;
    if (!node.initializer || !ts.isJsxExpression(node.initializer) || !node.initializer.expression) return;

    const htmlValue = this.extractHtmlKey(node.initializer.expression);
    if (!htmlValue) return;

    const evaluation = ctx.evaluator.evaluate(htmlValue);
    if (evaluation.state !== TaintState.TAINTED) return;

    const origin = evaluation.origin!;
    ctx.collector.report({
      kind: FindingKind.FRAMEWORK_BYPASS,
      // Fixed, not data-driven (unlike the Angular rules above): this one
      // prop always injects raw HTML, same ceiling as innerHTML — there's
      // no lower-risk variant of it to distinguish.
      severity: Severity.CRITICAL,
      sinkApi: 'dangerouslySetInnerHTML',
      ruleId: 'bypass.react.dangerously-set-inner-html',
      location: locationOf(node, ctx.sourceFile),
      snippet: snippetOf(node, ctx.sourceFile),
      origin,
      message:
        `dangerouslySetInnerHTML receives untrusted data from ${origin.sourceApi} ` +
        `without sanitization. Wrap the value with DOMPurify.sanitize().`,
    });
  }

  private extractHtmlKey(expr: ts.Expression): ts.Expression | undefined {
    let target: ts.Expression = expr;
    if (ts.isParenthesizedExpression(target)) target = target.expression;

    if (ts.isObjectLiteralExpression(target)) {
      const prop = target.properties.find(
        (p): p is ts.PropertyAssignment =>
          ts.isPropertyAssignment(p) &&
          (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) &&
          p.name.text === REACT_DANGEROUS_KEY,
      );
      return prop?.initializer;
    }
    // dangerouslySetInnerHTML={someObject} — evaluate the object itself.
    return target;
  }
}
