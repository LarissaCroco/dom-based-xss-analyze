/**
 * SinkRegistry — catalog of dangerous DOM injection vectors ("sinks").
 *
 * Adding a new sink is a pure data operation (Open/Closed Principle):
 * the traversal engine and visitors never need to change.
 *
 * Severity policy (per sink, not uniform):
 *   CRITICAL — untrusted data becomes markup or code in the CURRENT page,
 *              unconditionally and immediately (innerHTML, eval(), inline
 *              event handlers, ...). The textbook DOM XSS vector.
 *   HIGH     — still reaches code execution, but one step removed: it
 *              loads/schedules code from a value rather than injecting it
 *              inline (script.src, setTimeout("..."), iframe.srcdoc).
 *   MEDIUM   — no direct script execution in the current page, but the
 *              attacker fully controls where the browser navigates next
 *              (location.href/assign/replace) — including a `javascript:`
 *              URI, which is why this isn't LOW.
 * No DOM sink here is rated LOW: every one of them ends in either markup/
 * code injection or a full navigation hijack. LOW is reserved for the
 * framework-bypass side, where the ceiling is lower (see BypassRegistry.ts).
 */

import { Severity } from '../reporting/Finding';

export type SinkShape =
  /** Assignment sink: `el.innerHTML = value` */
  | 'property-assignment'
  /** Call sink where a given argument index is dangerous: `document.write(value)` */
  | 'call'
  /** Bare-identifier call sink, no receiver: `eval(value)`, `setTimeout(value, n)` */
  | 'bare-call'
  /** Constructor call sink: `new Function(value)` */
  | 'new-expression';

export interface SinkRule {
  /** Stable rule identifier used in reports and suppression directives. */
  readonly id: string;
  /**
   * Property, method, or bare function/constructor name, e.g. "innerHTML",
   * "write", "insertAdjacentHTML", "eval", "Function".
   */
  readonly memberName: string;
  /**
   * Optional receiver constraint as dot-path suffix ("document" for
   * document.write). Undefined = any receiver (innerHTML on any element).
   * Not applicable to 'bare-call' / 'new-expression' shapes.
   */
  readonly receiverPath?: string;
  readonly shape: SinkShape;
  /** Which argument carries the payload for call-shaped sinks (0-based). */
  readonly dangerousArgIndex?: number;
  /**
   * `setTimeout`/`setInterval`-style sinks are only dangerous when the
   * payload is a string of code, not a function reference — skip the
   * (extremely common, always-safe) `setTimeout(fn, ms)` pattern instead
   * of flagging it as a false positive.
   */
  readonly skipIfArgumentIsFunctionLike?: boolean;
  /**
   * Only for 'call' shapes: the sink only applies when the argument at
   * this index is a string literal matching `conditionalArgPattern` — a
   * dynamic (non-literal) value at that index is conservatively treated
   * as "can't confirm", so no finding is raised. Needed for sinks like
   * `setAttribute('onclick', payload)`, where the danger depends on
   * arg[0]'s VALUE, not just on which argument index is checked.
   */
  readonly conditionalArgIndex?: number;
  readonly conditionalArgPattern?: RegExp;
  /**
   * Only for 'property-assignment' shapes: the sink only applies when the
   * receiver was previously recorded in ElementTypeTracker as this exact
   * element type (e.g. "script" for `document.createElement('script')`).
   * Needed when the property name alone isn't a reliable signal (`.src`
   * on a <script> is a code-execution sink; on an <img> it isn't).
   */
  readonly requiresReceiverElementType?: string;
  readonly severity: Severity;
  /** Human-readable API label for the report, e.g. "document.write()". */
  readonly apiLabel: string;
}

const DEFAULT_SINKS: readonly SinkRule[] = [
  {
    id: 'dom.innerHTML',
    memberName: 'innerHTML',
    shape: 'property-assignment',
    severity: Severity.CRITICAL,
    apiLabel: 'innerHTML',
  },
  {
    id: 'dom.outerHTML',
    memberName: 'outerHTML',
    shape: 'property-assignment',
    severity: Severity.CRITICAL,
    apiLabel: 'outerHTML',
  },
  {
    id: 'dom.document.write',
    memberName: 'write',
    receiverPath: 'document',
    shape: 'call',
    dangerousArgIndex: 0,
    severity: Severity.CRITICAL,
    apiLabel: 'document.write()',
  },
  {
    id: 'dom.document.writeln',
    memberName: 'writeln',
    receiverPath: 'document',
    shape: 'call',
    dangerousArgIndex: 0,
    severity: Severity.CRITICAL,
    apiLabel: 'document.writeln()',
  },
  {
    id: 'dom.insertAdjacentHTML',
    memberName: 'insertAdjacentHTML',
    shape: 'call',
    dangerousArgIndex: 1, // (position, html)
    severity: Severity.CRITICAL,
    apiLabel: 'insertAdjacentHTML()',
  },
  {
    id: 'dom.range.createContextualFragment',
    memberName: 'createContextualFragment',
    shape: 'call',
    dangerousArgIndex: 0,
    severity: Severity.CRITICAL,
    apiLabel: 'Range.createContextualFragment()',
  },
  {
    id: 'jquery.html',
    memberName: 'html',
    shape: 'call',
    dangerousArgIndex: 0,
    severity: Severity.CRITICAL,
    apiLabel: '$(...).html()',
  },
  {
    id: 'dom.iframe.srcdoc',
    memberName: 'srcdoc',
    shape: 'property-assignment',
    severity: Severity.HIGH,
    apiLabel: 'iframe.srcdoc',
  },
  {
    id: 'dom.location.href',
    memberName: 'href',
    receiverPath: 'location',
    shape: 'property-assignment',
    severity: Severity.MEDIUM,
    apiLabel: 'location.href',
  },
  {
    id: 'dom.location.assign',
    memberName: 'assign',
    receiverPath: 'location',
    shape: 'call',
    dangerousArgIndex: 0,
    severity: Severity.MEDIUM,
    apiLabel: 'location.assign()',
  },
  {
    id: 'dom.location.replace',
    memberName: 'replace',
    receiverPath: 'location',
    shape: 'call',
    dangerousArgIndex: 0,
    severity: Severity.MEDIUM,
    apiLabel: 'location.replace()',
  },
  {
    id: 'dom.eval',
    memberName: 'eval',
    shape: 'bare-call',
    dangerousArgIndex: 0,
    severity: Severity.CRITICAL,
    apiLabel: 'eval()',
  },
  {
    id: 'dom.setTimeout.string',
    memberName: 'setTimeout',
    shape: 'bare-call',
    dangerousArgIndex: 0,
    skipIfArgumentIsFunctionLike: true,
    severity: Severity.HIGH,
    apiLabel: 'setTimeout()',
  },
  {
    id: 'dom.setInterval.string',
    memberName: 'setInterval',
    shape: 'bare-call',
    dangerousArgIndex: 0,
    skipIfArgumentIsFunctionLike: true,
    severity: Severity.HIGH,
    apiLabel: 'setInterval()',
  },
  {
    id: 'dom.function.constructor',
    memberName: 'Function',
    shape: 'new-expression',
    dangerousArgIndex: -1, // last argument is always the function body
    severity: Severity.CRITICAL,
    apiLabel: 'new Function()',
  },
  {
    id: 'dom.setAttribute.eventHandler',
    memberName: 'setAttribute',
    shape: 'call',
    dangerousArgIndex: 1,
    conditionalArgIndex: 0,
    conditionalArgPattern: /^on/i,
    severity: Severity.CRITICAL,
    apiLabel: 'setAttribute(event handler)',
  },
  {
    id: 'dom.script.src',
    memberName: 'src',
    shape: 'property-assignment',
    requiresReceiverElementType: 'script',
    severity: Severity.HIGH,
    apiLabel: 'script.src',
  },
];

export class SinkRegistry {
  private readonly rules: SinkRule[];

  constructor(extraRules: readonly SinkRule[] = []) {
    this.rules = [...DEFAULT_SINKS, ...extraRules];
  }

  register(rule: SinkRule): void {
    this.rules.push(rule);
  }

  findAssignmentSink(memberName: string, receiverPath: string): SinkRule | undefined {
    return this.rules.find((r) => {
      if (r.shape !== 'property-assignment' || r.memberName !== memberName) return false;
      if (!r.receiverPath) return true;
      return receiverPath === r.receiverPath || receiverPath.endsWith(`.${r.receiverPath}`);
    });
  }

  findCallSink(memberName: string, receiverPath: string): SinkRule | undefined {
    return this.rules.find((r) => {
      if (r.shape !== 'call' || r.memberName !== memberName) return false;
      if (!r.receiverPath) return true;
      return receiverPath === r.receiverPath || receiverPath.endsWith(`.${r.receiverPath}`);
    });
  }

  /** Bare-identifier call sinks: `eval(x)`, `setTimeout(x, n)` — no receiver. */
  findBareCallSink(name: string): SinkRule | undefined {
    return this.rules.find((r) => r.shape === 'bare-call' && r.memberName === name);
  }

  /** Constructor sinks: `new Function(x)`. */
  findNewExpressionSink(name: string): SinkRule | undefined {
    return this.rules.find((r) => r.shape === 'new-expression' && r.memberName === name);
  }
}
