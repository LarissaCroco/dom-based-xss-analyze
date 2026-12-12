/**
 * TaintTracker — data-flow state of the analysis.
 *
 * Single Responsibility: hold and mutate the taint symbol table.
 * It knows NOTHING about the AST beyond using scope nodes as opaque keys —
 * visitors feed it facts, the ExpressionEvaluator queries it.
 *
 * SCOPING: the table is keyed by (scope node, symbol name), not by name
 * alone. A flat name-keyed table merges every same-named variable in a
 * file: in lodash's test suite, seven independent `var debounced` in seven
 * different test functions shared one entry, and a `_.prototype.value`
 * read 22k lines away made all of them tainted. Lookup walks the scope
 * chain outward, which is what gives closures the right answer while
 * keeping siblings apart.
 */

import ts from 'typescript';
import { TaintOrigin } from '../reporting/Finding';

export enum TaintState {
  UNKNOWN = 'UNKNOWN',
  TAINTED = 'TAINTED',
  /** Explicitly cleaned by a recognized sanitizer. */
  SANITIZED = 'SANITIZED',
  /** Provably static (literal / constant composition). */
  SAFE_LITERAL = 'SAFE_LITERAL',
}

export interface TaintRecord {
  readonly state: TaintState;
  /** Present when state === TAINTED. */
  readonly origin?: TaintOrigin;
}

const UNKNOWN_RECORD: TaintRecord = { state: TaintState.UNKNOWN };

export class TaintTracker {
  private readonly scopes = new Map<ts.Node, Map<string, TaintRecord>>();
  private dirty = false;
  private sanitizedFlows = 0;

  /**
   * The file's top-level scope, remembered so the Vue template scanner can
   * still resolve script-level variables. That scanner parses each template
   * expression into its own throwaway SourceFile, so its scope chain never
   * contains the <script> block's SourceFile — without this fallback every
   * `v-html="bio"` would stop resolving and Vue detection would regress to
   * zero, silently.
   */
  private rootScope: ts.Node | undefined;

  private bucket(scope: ts.Node): Map<string, TaintRecord> {
    if (ts.isSourceFile(scope) && !this.rootScope) this.rootScope = scope;
    let table = this.scopes.get(scope);
    if (!table) {
      table = new Map();
      this.scopes.set(scope, table);
    }
    return table;
  }

  /** Marks a symbol as tainted in `scope`, recording provenance. Idempotent. */
  markTainted(symbol: string, origin: TaintOrigin, scope: ts.Node): void {
    const table = this.bucket(scope);
    if (table.get(symbol)?.state === TaintState.TAINTED) return;
    table.set(symbol, { state: TaintState.TAINTED, origin });
    this.dirty = true;
  }

  /** Removes the danger label after a recognized sanitizer call. */
  markSanitized(symbol: string, scope: ts.Node): void {
    const table = this.bucket(scope);
    if (table.get(symbol)?.state === TaintState.SANITIZED) return;
    table.set(symbol, { state: TaintState.SANITIZED });
    this.sanitizedFlows++;
    this.dirty = true;
  }

  markSafeLiteral(symbol: string, scope: ts.Node): void {
    const table = this.bucket(scope);
    const current = table.get(symbol);
    if (current?.state === TaintState.SAFE_LITERAL) return;
    // Never downgrade an existing TAINTED record via a later literal
    // reassignment in a different branch — stay conservative.
    if (current?.state === TaintState.TAINTED) return;
    table.set(symbol, { state: TaintState.SAFE_LITERAL });
    this.dirty = true;
  }

  /**
   * Declares a binding in `scope` with no taint fact attached, so that a
   * lookup stops here instead of continuing outward.
   *
   * This is what makes function parameters shadow an outer variable of the
   * same name. Without it, scoping alone does not fix the reported false
   * positives: in `new Promise((res) => setTimeout(res, 1000))` the inner
   * `res` would still resolve up the chain to an outer `res` holding a
   * fetch response, and the callback would still be flagged.
   *
   * Never overwrites a fact already recorded for that scope — the fixpoint
   * re-runs declarations on every pass, and clobbering here would erase
   * taint learned in an earlier pass.
   */
  declare(symbol: string, scope: ts.Node): void {
    const table = this.bucket(scope);
    if (table.has(symbol)) return;
    table.set(symbol, UNKNOWN_RECORD);
  }

  /**
   * Resolves `symbol` walking `scopeChain` from innermost outward, so an
   * inner declaration shadows an outer one and a closure still sees the
   * variable it captures.
   */
  lookup(symbol: string, scopeChain: readonly ts.Node[]): TaintRecord {
    for (const scope of scopeChain) {
      const record = this.scopes.get(scope)?.get(symbol);
      if (record) return record;
    }
    // Vue template fallback — see rootScope.
    if (this.rootScope && !scopeChain.includes(this.rootScope)) {
      const record = this.scopes.get(this.rootScope)?.get(symbol);
      if (record) return record;
    }
    return UNKNOWN_RECORD;
  }

  /**
   * Scope that already binds `symbol`, searching innermost outward.
   * Assignment writes there rather than to the current scope, so
   * `x = tainted` inside a nested function updates the `x` it actually
   * targets instead of creating a shadow that hides the real one.
   */
  declaringScope(symbol: string, scopeChain: readonly ts.Node[]): ts.Node | undefined {
    for (const scope of scopeChain) {
      if (this.scopes.get(scope)?.has(symbol)) return scope;
    }
    return undefined;
  }

  isTainted(symbol: string, scopeChain: readonly ts.Node[]): boolean {
    return this.lookup(symbol, scopeChain).state === TaintState.TAINTED;
  }

  /** Fixpoint support: true if any fact changed since the last reset. */
  consumeDirtyFlag(): boolean {
    const wasDirty = this.dirty;
    this.dirty = false;
    return wasDirty;
  }

  get sanitizedFlowsCount(): number {
    return this.sanitizedFlows;
  }
}
