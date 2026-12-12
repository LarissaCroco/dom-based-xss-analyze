/**
 * TaintPropagationVisitor — data-flow labeling phase.
 *
 * Responsibilities (and nothing else — SRP):
 *   1. Classify variables initialized from untrusted sources as TAINTED.
 *   2. Propagate the label through assignments and concatenations.
 *   3. UNTAINT variables wrapped by recognized sanitizers
 *      (dictionary-based control-flow validation).
 *   4. Declare function parameters so they shadow outer bindings.
 *
 * It never emits findings; detection belongs to sink visitors.
 */

import ts from 'typescript';
import { NodeVisitor } from './NodeVisitor';
import { AnalysisContext } from '../core/AnalysisContext';
import { TaintState } from '../core/TaintTracker';
import { assignmentTargetName, enclosingScopeChain } from '../core/AstUtils';

export class TaintPropagationVisitor implements NodeVisitor {
  readonly name = 'taint-propagation';

  visitVariableDeclaration(node: ts.VariableDeclaration, ctx: AnalysisContext): void {
    if (!node.initializer || !ts.isIdentifier(node.name)) return;
    // A declaration always binds in the scope it is written in, even when
    // an outer scope has the same name — that is what shadowing means.
    const scope = enclosingScopeChain(node)[0];
    if (!scope) return;
    this.applyFlow(node.name.text, node.initializer, ctx, /* isCompound */ false, scope);
  }

  visitAssignment(node: ts.BinaryExpression, ctx: AnalysisContext): void {
    const target = assignmentTargetName(node.left);
    if (!target) return;

    const chain = enclosingScopeChain(node);
    if (chain.length === 0) return;
    // Assignment updates the binding it actually refers to. Writing to the
    // current scope instead would create a shadow that hides the real
    // variable from every later read in the outer scope.
    const scope = ctx.taint.declaringScope(target, chain) ?? chain[0];

    const isCompound = node.operatorToken.kind === ts.SyntaxKind.PlusEqualsToken;
    this.applyFlow(target, node.right, ctx, isCompound, scope);
  }

  /**
   * Parameters bind in their own function's scope with no taint fact, so a
   * lookup stops there instead of walking out to a same-named variable
   * elsewhere. Without this, `new Promise((res) => setTimeout(res, 1000))`
   * still resolves `res` to an outer response object and still fires.
   */
  visitParameter(node: ts.ParameterDeclaration, ctx: AnalysisContext): void {
    if (!ts.isIdentifier(node.name)) return;
    const scope = enclosingScopeChain(node)[0];
    if (!scope) return;
    ctx.taint.declare(node.name.text, scope);
  }

  // ------------------------------------------------------------------

  private applyFlow(
    target: string,
    rhs: ts.Expression,
    ctx: AnalysisContext,
    isCompound: boolean,
    scope: ts.Node,
  ): void {
    const evaluation = ctx.evaluator.evaluate(rhs);

    switch (evaluation.state) {
      case TaintState.TAINTED:
        ctx.taint.markTainted(target, evaluation.origin!, scope);
        return;

      case TaintState.SANITIZED:
        // `x += sanitized` keeps x's previous taint; plain `x = sanitized` cleans it.
        if (!isCompound) ctx.taint.markSanitized(target, scope);
        return;

      case TaintState.SAFE_LITERAL:
        if (!isCompound) ctx.taint.markSafeLiteral(target, scope);
        return;

      case TaintState.UNKNOWN:
      default:
        return; // No new fact.
    }
  }
}
