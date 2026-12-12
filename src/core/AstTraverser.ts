/**
 * AstTraverser — the STRUCTURE side of the Visitor Pattern.
 *
 * It owns the recursive descent over the ts.SourceFile and dispatches
 * strongly-typed callbacks to every registered NodeVisitor. It contains
 * ZERO security logic: rules live in visitors, keeping the primary AST
 * processor untouched when new rules/sinks are added.
 */

import ts from 'typescript';
import { NodeVisitor } from '../visitors/NodeVisitor';
import { AnalysisContext } from './AnalysisContext';

const ASSIGNMENT_OPERATORS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsToken,
  ts.SyntaxKind.PlusEqualsToken,
]);

export class AstTraverser {
  private readonly visitors: NodeVisitor[] = [];

  register(visitor: NodeVisitor): this {
    this.visitors.push(visitor);
    return this;
  }

  traverse(ctx: AnalysisContext): void {
    const walk = (node: ts.Node): void => {
      this.dispatch(node, ctx);
      ts.forEachChild(node, walk);
    };
    walk(ctx.sourceFile);
  }

  // ------------------------------------------------------------------

  private dispatch(node: ts.Node, ctx: AnalysisContext): void {
    if (ts.isBinaryExpression(node) && ASSIGNMENT_OPERATORS.has(node.operatorToken.kind)) {
      for (const v of this.visitors) v.visitAssignment?.(node, ctx);
      return;
    }

    if (ts.isVariableDeclaration(node)) {
      for (const v of this.visitors) v.visitVariableDeclaration?.(node, ctx);
      return;
    }

    if (ts.isParameter(node)) {
      for (const v of this.visitors) v.visitParameter?.(node, ctx);
      return;
    }

    if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
      for (const v of this.visitors) v.visitPropertyAccess?.(node, ctx);
      return;
    }

    if (ts.isCallExpression(node)) {
      for (const v of this.visitors) v.visitCall?.(node, ctx);
      return;
    }

    if (ts.isNewExpression(node)) {
      for (const v of this.visitors) v.visitNewExpression?.(node, ctx);
      return;
    }

    if (ts.isJsxAttribute(node)) {
      for (const v of this.visitors) v.visitJsxAttribute?.(node, ctx);
      return;
    }
  }
}
