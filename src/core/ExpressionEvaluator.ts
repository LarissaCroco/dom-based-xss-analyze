/**
 * ExpressionEvaluator — recursive classifier of AST expressions.
 *
 * Given any ts.Expression it answers: is this value TAINTED, SANITIZED,
 * a SAFE_LITERAL, or UNKNOWN? It walks *backwards* through the syntax
 * tree (identifiers -> symbol table, calls -> sanitizer dictionary,
 * concatenations -> taint union), implementing the control-flow
 * "untaint" rules that keep false positives down.
 *
 * `evaluate()` is a chain of per-shape handlers, one per AST node kind it
 * knows how to classify. Each handler returns `undefined` to mean "not my
 * shape, try the next one" and an `Evaluation` to mean "done" — so the
 * dispatch order below is also the full list of expression shapes this
 * evaluator understands. Anything no handler claims falls through to
 * UNKNOWN, which never triggers an alert (see SinkDetectionVisitor).
 */

import ts from 'typescript';
import { TaintTracker, TaintState } from './TaintTracker';
import { SourceRegistry } from '../rules/SourceRegistry';
import { SanitizerRegistry } from '../rules/SanitizerRegistry';
import { TaintOrigin } from '../reporting/Finding';
import { enclosingScopeChain, getDotPath, locationOf, snippetOf } from './AstUtils';

export interface Evaluation {
  readonly state: TaintState;
  readonly origin?: TaintOrigin;
}

const SAFE: Evaluation = { state: TaintState.SAFE_LITERAL };
const UNKNOWN: Evaluation = { state: TaintState.UNKNOWN };
const SANITIZED: Evaluation = { state: TaintState.SANITIZED };

export class ExpressionEvaluator {
  constructor(
    private readonly taint: TaintTracker,
    private readonly sources: SourceRegistry,
    private readonly sanitizers: SanitizerRegistry,
    private readonly sourceFile: ts.SourceFile,
  ) {}

  evaluate(expr: ts.Expression): Evaluation {
    return (
      this.evaluateStaticLiteral(expr) ??
      this.evaluateTransparentWrapper(expr) ??
      this.evaluateAwait(expr) ??
      this.evaluateTemplateExpression(expr) ??
      this.evaluateBinaryExpression(expr) ??
      this.evaluateConditionalExpression(expr) ??
      this.evaluateIdentifier(expr) ??
      this.evaluatePropertyAccess(expr) ??
      this.evaluateCallExpression(expr) ??
      this.evaluateConstructorCall(expr) ??
      this.evaluateObjectLiteral(expr) ??
      this.evaluateArrayLiteral(expr) ??
      UNKNOWN
    );
  }

  // --- evaluate() handlers, one per expression shape --------------------

  /** String/numeric/boolean/null literals: provably safe. */
  private evaluateStaticLiteral(expr: ts.Expression): Evaluation | undefined {
    const isBooleanOrNullKeyword =
      expr.kind === ts.SyntaxKind.TrueKeyword ||
      expr.kind === ts.SyntaxKind.FalseKeyword ||
      expr.kind === ts.SyntaxKind.NullKeyword;

    const isLiteral =
      ts.isStringLiteral(expr) ||
      ts.isNoSubstitutionTemplateLiteral(expr) ||
      ts.isNumericLiteral(expr) ||
      isBooleanOrNullKeyword;

    return isLiteral ? SAFE : undefined;
  }

  /** Parenthesized expressions / type assertions: transparent wrappers. */
  private evaluateTransparentWrapper(expr: ts.Expression): Evaluation | undefined {
    if (ts.isParenthesizedExpression(expr) || ts.isAsExpression(expr) || ts.isNonNullExpression(expr)) {
      return this.evaluate(expr.expression);
    }
    return undefined;
  }

  /**
   * `await` unwraps the Promise, never the taint — it changes the runtime
   * type, but the *value* that comes out is the one that went in, so its
   * classification is the operand's. Without this, `await` fell through to
   * the UNKNOWN default and silently DISCARDED taint the analysis had
   * already established, making every `async` code path a blind spot
   * (`const h = location.hash; el.innerHTML = await Promise.resolve(h)`
   * went unreported).
   */
  private evaluateAwait(expr: ts.Expression): Evaluation | undefined {
    return ts.isAwaitExpression(expr) ? this.evaluate(expr.expression) : undefined;
  }

  /** Template literal with substitutions: union of the interpolated spans. */
  private evaluateTemplateExpression(expr: ts.Expression): Evaluation | undefined {
    if (!ts.isTemplateExpression(expr)) return undefined;
    return this.combine(expr.templateSpans.map((span) => this.evaluate(span.expression)));
  }

  /** String concatenation, assignment-as-expression, and other binary ops. */
  private evaluateBinaryExpression(expr: ts.Expression): Evaluation | undefined {
    if (!ts.isBinaryExpression(expr)) return undefined;
    if (expr.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      // Assignment used as expression: taint of the RHS.
      return this.evaluate(expr.right);
    }
    return this.combine([this.evaluate(expr.left), this.evaluate(expr.right)]);
  }

  /** Ternary: either branch may flow to the sink. */
  private evaluateConditionalExpression(expr: ts.Expression): Evaluation | undefined {
    if (!ts.isConditionalExpression(expr)) return undefined;
    return this.combine([this.evaluate(expr.whenTrue), this.evaluate(expr.whenFalse)]);
  }

  /** Identifiers: consult the symbol table, then the source-name hints. */
  private evaluateIdentifier(expr: ts.Expression): Evaluation | undefined {
    if (!ts.isIdentifier(expr)) return undefined;

    const record = this.taint.lookup(expr.text, enclosingScopeChain(expr));
    if (record.state !== TaintState.UNKNOWN) {
      return { state: record.state, origin: record.origin };
    }
    if (this.sources.isTaintedIdentifierHint(expr.text)) {
      return { state: TaintState.TAINTED, origin: this.originFrom(expr, `identifier "${expr.text}"`) };
    }
    return UNKNOWN;
  }

  /** Property/element access: match the dotted path against the source registry. */
  private evaluatePropertyAccess(expr: ts.Expression): Evaluation | undefined {
    if (!ts.isPropertyAccessExpression(expr) && !ts.isElementAccessExpression(expr)) return undefined;

    const path = getDotPath(expr);
    if (path) {
      // Match the full path AND every prefix: a property read over a
      // tainted source is itself tainted (queryParams['bio'],
      // this.$route.query.msg, location.search.substring, ...).
      const segments = path.split('.');
      for (let end = segments.length; end >= 1; end--) {
        const prefix = segments.slice(0, end).join('.');
        const rule = this.sources.match(prefix, /* isCall */ false);
        if (rule) {
          return { state: TaintState.TAINTED, origin: this.originFrom(expr, rule.label) };
        }
      }
      // Property read over a tainted root object propagates taint
      // (e.g. `params.msg` where `params` is tainted).
      const root = path.split('.')[0];
      const rootRecord = this.taint.lookup(root, enclosingScopeChain(expr));
      if (rootRecord.state === TaintState.TAINTED) {
        return { state: TaintState.TAINTED, origin: rootRecord.origin };
      }
    }
    return UNKNOWN;
  }

  /** Calls: sanitizers untaint; source calls taint; else propagate. */
  private evaluateCallExpression(expr: ts.Expression): Evaluation | undefined {
    return ts.isCallExpression(expr) ? this.evaluateCall(expr) : undefined;
  }

  /** `new URL(location.href).searchParams`-style constructions. */
  private evaluateConstructorCall(expr: ts.Expression): Evaluation | undefined {
    if (!ts.isNewExpression(expr)) return undefined;
    const args = expr.arguments ?? ([] as unknown as ts.NodeArray<ts.Expression>);
    return this.combine(Array.from(args).map((a) => this.evaluate(a)));
  }

  private evaluateObjectLiteral(expr: ts.Expression): Evaluation | undefined {
    if (!ts.isObjectLiteralExpression(expr)) return undefined;
    const evals = expr.properties.filter(ts.isPropertyAssignment).map((p) => this.evaluate(p.initializer));
    return this.combine(evals);
  }

  private evaluateArrayLiteral(expr: ts.Expression): Evaluation | undefined {
    if (!ts.isArrayLiteralExpression(expr)) return undefined;
    return this.combine(expr.elements.map((e) => this.evaluate(e)));
  }

  // --- evaluateCall() handlers, one per taint decision on a call ---------

  private evaluateCall(call: ts.CallExpression): Evaluation {
    const calleePath = getDotPath(call.expression) ?? '';
    return (
      this.evaluateSanitizerCall(calleePath) ??
      this.evaluateSourceCall(calleePath, call) ??
      this.evaluatePassthroughCall(call) ??
      this.evaluateArgumentPropagation(call)
    );
  }

  /** Recognized sanitizer -> flow is attested clean, regardless of args. */
  private evaluateSanitizerCall(calleePath: string): Evaluation | undefined {
    if (calleePath && this.sanitizers.match(calleePath)) return SANITIZED;
    return undefined;
  }

  /** Registered taint-source call (URLSearchParams.get, getItem, ...). */
  private evaluateSourceCall(calleePath: string, call: ts.CallExpression): Evaluation | undefined {
    if (!calleePath) return undefined;
    const sourceRule = this.sources.match(calleePath, /* isCall */ true);
    if (!sourceRule) return undefined;
    return { state: TaintState.TAINTED, origin: this.originFrom(call, sourceRule.label) };
  }

  /** String-method pass-through: taint survives .trim(), .slice(), etc. */
  private evaluatePassthroughCall(call: ts.CallExpression): Evaluation | undefined {
    if (!ts.isPropertyAccessExpression(call.expression)) return undefined;
    const receiverEval = this.evaluate(call.expression.expression);
    return receiverEval.state === TaintState.TAINTED ? receiverEval : undefined;
  }

  /** Unknown function: conservatively propagate taint of arguments. */
  private evaluateArgumentPropagation(call: ts.CallExpression): Evaluation {
    const argEvals = call.arguments.map((a) => this.evaluate(a));
    const combined = this.combine(argEvals);
    return combined.state === TaintState.TAINTED ? combined : UNKNOWN;
  }

  // -----------------------------------------------------------------------

  /** Taint dominates; then UNKNOWN; SANITIZED and SAFE only if uniform. */
  private combine(evals: readonly Evaluation[]): Evaluation {
    if (evals.length === 0) return SAFE;
    const tainted = evals.find((e) => e.state === TaintState.TAINTED);
    if (tainted) return tainted;
    if (evals.some((e) => e.state === TaintState.UNKNOWN)) return UNKNOWN;
    if (evals.some((e) => e.state === TaintState.SANITIZED)) return SANITIZED;
    return SAFE;
  }

  private originFrom(node: ts.Node, label: string): TaintOrigin {
    return {
      sourceApi: label,
      location: locationOf(node, this.sourceFile),
      snippet: snippetOf(node, this.sourceFile),
    };
  }
}
