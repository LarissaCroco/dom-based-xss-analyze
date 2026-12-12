/**
 * NodeVisitor — the Visitor Pattern contract.
 *
 * The security-validation ALGORITHM lives in concrete visitors; the
 * hierarchical AST DATA STRUCTURE is walked exclusively by the
 * AstTraverser. Adding a new security rule = adding a new visitor;
 * the traverser never changes (Open/Closed Principle).
 *
 * Each visit method targets a specific AST node family, notably
 * PropertyAccessExpression, assignment expressions and CallExpression,
 * as demanded by the engine specification.
 */

import ts from 'typescript';
import { AnalysisContext } from '../core/AnalysisContext';

export interface NodeVisitor {
  /** Diagnostic name for logs. */
  readonly name: string;

  /** `x = y`, `x += y` — ts.BinaryExpression with assignment operator. */
  visitAssignment?(node: ts.BinaryExpression, ctx: AnalysisContext): void;

  /** `const x = y` — declarations behave as initial assignments. */
  visitVariableDeclaration?(node: ts.VariableDeclaration, ctx: AnalysisContext): void;

  /** `function f(p)`, `(p) => …` — parameters bind a name in the function's own scope. */
  visitParameter?(node: ts.ParameterDeclaration, ctx: AnalysisContext): void;

  /** `a.b` and `a["b"]`. */
  visitPropertyAccess?(node: ts.PropertyAccessExpression | ts.ElementAccessExpression, ctx: AnalysisContext): void;

  /** `f(...)` and `obj.m(...)`. */
  visitCall?(node: ts.CallExpression, ctx: AnalysisContext): void;

  /** `new X(...)` — needed for `new Function(payload)`. */
  visitNewExpression?(node: ts.NewExpression, ctx: AnalysisContext): void;

  /** JSX attributes — needed for React's dangerouslySetInnerHTML. */
  visitJsxAttribute?(node: ts.JsxAttribute, ctx: AnalysisContext): void;
}
