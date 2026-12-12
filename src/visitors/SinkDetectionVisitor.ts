/**
 * SinkDetectionVisitor — vulnerability detection phase.
 *
 * Fires a finding ONLY under the exact required condition: the data keeps
 * an UNINTERRUPTED tainted status from origin to the DOM sink. Sanitized,
 * literal or unknown flows never trigger alerts (false-positive control).
 *
 * Sinks come from the SinkRegistry, so new DOM vectors are added as data
 * — this visitor's code never changes for that.
 */

import ts from 'typescript';
import { NodeVisitor } from './NodeVisitor';
import { AnalysisContext } from '../core/AnalysisContext';
import { TaintState } from '../core/TaintTracker';
import { FindingKind } from '../reporting/Finding';
import { SinkRule } from '../rules/SinkRegistry';
import { getDotPath, locationOf, snippetOf } from '../core/AstUtils';

export class SinkDetectionVisitor implements NodeVisitor {
  readonly name = 'sink-detection';

  /** Assignment sinks: `el.innerHTML = payload`, `location.href = payload`. */
  visitAssignment(node: ts.BinaryExpression, ctx: AnalysisContext): void {
    if (!ctx.isFinalPass) return;
    if (!ts.isPropertyAccessExpression(node.left)) return;

    const receiverPath = getDotPath(node.left.expression) ?? '';
    const sink = ctx.sinks.findAssignmentSink(node.left.name.text, receiverPath);
    if (!sink) return;

    if (sink.requiresReceiverElementType) {
      const elementType = ctx.elementTypes.lookup(receiverPath);
      if (elementType !== sink.requiresReceiverElementType) return;
    }

    this.checkPayload(node.right, sink, node, ctx);
  }

  /**
   * Call sinks: `document.write(payload)`, `el.insertAdjacentHTML(pos, payload)`
   * (member calls), and bare-identifier calls: `eval(payload)`, `setTimeout(payload, n)`.
   */
  visitCall(node: ts.CallExpression, ctx: AnalysisContext): void {
    if (!ctx.isFinalPass) return;

    let sink;
    if (ts.isPropertyAccessExpression(node.expression)) {
      const memberName = node.expression.name.text;
      const receiverPath = getDotPath(node.expression.expression) ?? '';
      sink = ctx.sinks.findCallSink(memberName, receiverPath);
    } else if (ts.isIdentifier(node.expression)) {
      sink = ctx.sinks.findBareCallSink(node.expression.text);
    } else {
      return;
    }
    if (!sink) return;

    if (sink.conditionalArgIndex !== undefined) {
      const condArg = node.arguments[sink.conditionalArgIndex];
      const literal = condArg && ts.isStringLiteral(condArg) ? condArg.text : undefined;
      // Dynamic (non-literal) condition argument: can't confirm the
      // condition holds, so stay conservative and don't flag it.
      if (literal === undefined || !sink.conditionalArgPattern?.test(literal)) return;
    }

    const payload = this.resolveArgument(node.arguments, sink.dangerousArgIndex);
    if (!payload) return;
    if (sink.skipIfArgumentIsFunctionLike && this.isFunctionLike(payload)) return;

    this.checkPayload(payload, sink, node, ctx);
  }

  /** Constructor sinks: `new Function(payload)` — the LAST argument is the code body. */
  visitNewExpression(node: ts.NewExpression, ctx: AnalysisContext): void {
    if (!ctx.isFinalPass) return;
    if (!node.expression || !ts.isIdentifier(node.expression)) return;

    const sink = ctx.sinks.findNewExpressionSink(node.expression.text);
    if (!sink) return;

    const payload = this.resolveArgument(node.arguments ?? [], sink.dangerousArgIndex);
    if (!payload) return;

    this.checkPayload(payload, sink, node, ctx);
  }

  // ------------------------------------------------------------------

  /** `-1` means "last argument" (needed for `new Function(...)`'s variable arity). */
  private resolveArgument(
    args: ts.NodeArray<ts.Expression> | readonly ts.Expression[],
    index: number | undefined,
  ): ts.Expression | undefined {
    if (args.length === 0) return undefined;
    if (index === -1) return args[args.length - 1];
    return args[index ?? 0];
  }

  /**
   * Only catches inline function literals (`setTimeout(function(){}, n)` /
   * `setTimeout(() => {}, n)`) — deliberately does NOT treat a bare
   * identifier as function-like. Every taint source in this tool is a
   * string-valued API (location.*, document.referrer, ...), so a variable
   * the tracker considers TAINTED can never actually be a function
   * reference; excluding identifiers here would blind the sink to the
   * exact case it exists to catch: `setTimeout(taintedString, n)`.
   */
  private isFunctionLike(node: ts.Expression): boolean {
    return ts.isFunctionExpression(node) || ts.isArrowFunction(node);
  }

  private checkPayload(
    payload: ts.Expression,
    sink: SinkRule,
    statementNode: ts.Node,
    ctx: AnalysisContext,
  ): void {
    const evaluation = ctx.evaluator.evaluate(payload);
    if (evaluation.state !== TaintState.TAINTED) return; // sanitized / literal / unknown => no alert

    const origin = evaluation.origin!;
    ctx.collector.report({
      kind: FindingKind.DOM_XSS,
      severity: sink.severity,
      sinkApi: sink.apiLabel,
      ruleId: sink.id,
      location: locationOf(statementNode, ctx.sourceFile),
      snippet: snippetOf(statementNode, ctx.sourceFile),
      origin,
      message:
        `Untrusted data from ${origin.sourceApi} reaches ${sink.apiLabel} without sanitization. ` +
        `Sanitize with DOMPurify.sanitize()/sanitize-html or use safe DOM APIs (textContent).`,
    });
  }
}
