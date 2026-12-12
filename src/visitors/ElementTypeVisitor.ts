/**
 * ElementTypeVisitor — recognizes `document.createElement('script')` and
 * records the resulting variable's element type in ElementTypeTracker, so
 * sink rules that need to know the receiver's DOM element kind (not just
 * its property name) can consult it later.
 *
 * Runs in phase 1 alongside TaintPropagationVisitor (same pass structure);
 * it never emits findings — SRP mirrors TaintPropagationVisitor exactly,
 * just for a different fact.
 */

import ts from 'typescript';
import { NodeVisitor } from './NodeVisitor';
import { AnalysisContext } from '../core/AnalysisContext';
import { getDotPath, assignmentTargetName } from '../core/AstUtils';

export class ElementTypeVisitor implements NodeVisitor {
  readonly name = 'element-type';

  visitVariableDeclaration(node: ts.VariableDeclaration, ctx: AnalysisContext): void {
    if (!node.initializer || !ts.isIdentifier(node.name)) return;
    this.recordIfCreateElement(node.name.text, node.initializer, ctx);
  }

  visitAssignment(node: ts.BinaryExpression, ctx: AnalysisContext): void {
    const target = assignmentTargetName(node.left);
    if (!target) return;
    this.recordIfCreateElement(target, node.right, ctx);
  }

  private recordIfCreateElement(target: string, rhs: ts.Expression, ctx: AnalysisContext): void {
    if (!ts.isCallExpression(rhs) || !ts.isPropertyAccessExpression(rhs.expression)) return;
    if (rhs.expression.name.text !== 'createElement') return;

    const receiverPath = getDotPath(rhs.expression.expression) ?? '';
    if (receiverPath !== 'document' && !receiverPath.endsWith('.document')) return;

    const tagArg = rhs.arguments[0];
    if (!tagArg || !ts.isStringLiteral(tagArg)) return;

    ctx.elementTypes.markElementType(target, tagArg.text.toLowerCase());
  }
}
