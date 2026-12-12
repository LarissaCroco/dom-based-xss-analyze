/**
 * AstUtils — small, pure helper functions over the TypeScript AST.
 * No state, no side effects (Clean Code: utility cohesion).
 */

import ts from 'typescript';
import { CodeLocation } from '../reporting/Finding';

/**
 * Flattens a (possibly chained) expression into a dot-path string:
 *   window.location.search        -> "window.location.search"
 *   this.$route.query             -> "this.$route.query"
 *   new URL(x).searchParams.get   -> "searchParams.get" (opaque head dropped)
 * Returns undefined when the expression cannot be represented as a path.
 */
export function getDotPath(expr: ts.Expression): string | undefined {
  if (ts.isIdentifier(expr)) return expr.text;
  if (expr.kind === ts.SyntaxKind.ThisKeyword) return 'this';

  if (ts.isPropertyAccessExpression(expr)) {
    const head = getDotPath(expr.expression);
    const tail = expr.name.text;
    return head ? `${head}.${tail}` : tail;
  }

  if (ts.isElementAccessExpression(expr)) {
    const head = getDotPath(expr.expression);
    if (ts.isStringLiteral(expr.argumentExpression)) {
      const tail = expr.argumentExpression.text;
      return head ? `${head}.${tail}` : tail;
    }
    return head;
  }

  if (ts.isCallExpression(expr) || ts.isNewExpression(expr)) {
    // Opaque head: keep only the trailing accessor chain readable.
    return undefined;
  }

  if (ts.isParenthesizedExpression(expr) || ts.isNonNullExpression(expr) || ts.isAsExpression(expr)) {
    return getDotPath(expr.expression);
  }

  return undefined;
}

/** 1-based line/column of a node. */
export function locationOf(node: ts.Node, sourceFile: ts.SourceFile): CodeLocation {
  const { line, character } = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
  return { filePath: sourceFile.fileName, line: line + 1, column: character + 1 };
}

/** Trimmed single-line snippet of a node's text (report friendliness). */
export function snippetOf(node: ts.Node, sourceFile: ts.SourceFile, maxLength = 120): string {
  const text = node.getText(sourceFile).replace(/\s+/g, ' ').trim();
  return text.length > maxLength ? `${text.slice(0, maxLength - 1)}…` : text;
}

/** Resolves the left-most identifier of an assignment target, if simple. */
export function assignmentTargetName(expr: ts.Expression): string | undefined {
  if (ts.isIdentifier(expr)) return expr.text;
  return undefined;
}

/**
 * Nodes that open a new binding scope for `enclosingScopeChain`.
 *
 * Function-level granularity only — block scoping (`let`/`const` inside an
 * `if`) is deliberately NOT modeled. Treating a block-scoped binding as if
 * it belonged to the enclosing function is the conservative direction: it
 * can merge two siblings that JavaScript would keep apart, never split one
 * that JavaScript keeps together, so it cannot lose taint that real
 * execution would preserve.
 */
function opensScope(node: ts.Node): boolean {
  return (
    ts.isSourceFile(node) ||
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) ||
    ts.isConstructorDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) ||
    ts.isSetAccessorDeclaration(node)
  );
}

const SCOPE_CHAIN_CACHE = new WeakMap<ts.Node, readonly ts.Node[]>();

/**
 * Scope nodes enclosing `node`, innermost first, ending at the SourceFile.
 *
 * Derived from the node's own ancestry (`setParentNodes: true` is required
 * and already set by every createSourceFile call in Analyzer) rather than
 * from a stack maintained during traversal. That matters because the
 * pipeline traverses the same file several times — once per fixpoint pass,
 * then again for detection — and a push/pop stack that got unbalanced on
 * any path would silently corrupt every lookup after it. Ancestry gives the
 * same answer regardless of how the node was reached, or how many times.
 *
 * Memoized per node: the fixpoint would otherwise re-walk the ancestor
 * chain of every identifier on every pass.
 */
export function enclosingScopeChain(node: ts.Node): readonly ts.Node[] {
  const cached = SCOPE_CHAIN_CACHE.get(node);
  if (cached) return cached;

  const chain: ts.Node[] = [];
  for (let current: ts.Node | undefined = node; current; current = current.parent) {
    if (opensScope(current)) chain.push(current);
  }
  SCOPE_CHAIN_CACHE.set(node, chain);
  return chain;
}
