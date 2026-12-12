/**
 * BypassRegistry — framework-native APIs that DISABLE built-in XSS defenses.
 *
 * Policy required by the spec:
 *   - Argument is a static string literal (hardcoded)  -> SAFE
 *   - Argument was previously sanitized (untainted)    -> SAFE
 *   - Argument flows from a dynamic untrusted source   -> alert, at the
 *     severity below (NOT uniformly CRITICAL — the blast radius of
 *     bypassing Angular's sanitizer depends on WHICH trust context you
 *     bypass):
 *       trust-html / trust-script -> CRITICAL: markup or code runs in the
 *         current page immediately, the same ceiling as innerHTML/eval.
 *       trust-resource-url        -> HIGH: loads a remote resource
 *         (iframe/object src, etc.) that can itself execute code, but one
 *         step removed from direct injection.
 *       trust-url                 -> MEDIUM: full control over navigation
 *         (incl. `javascript:` URIs), same tier as the location.* sinks.
 *       trust-style                -> LOW: CSS injection. No script
 *         execution in any modern browser (the old IE `expression()`
 *         vector is long dead) — risk is UI redress / limited data
 *         exfiltration via selectors, not code execution.
 */

import { Severity } from '../reporting/Finding';

export interface BypassRule {
  readonly id: string;
  /** Method name suffix, e.g. "bypassSecurityTrustHtml". */
  readonly methodName: string;
  readonly framework: 'angular' | 'react' | 'vue' | 'generic';
  readonly severity: Severity;
  readonly apiLabel: string;
}

const DEFAULT_BYPASSES: readonly BypassRule[] = [
  { id: 'bypass.angular.trust-html', methodName: 'bypassSecurityTrustHtml', framework: 'angular', severity: Severity.CRITICAL, apiLabel: 'DomSanitizer.bypassSecurityTrustHtml()' },
  { id: 'bypass.angular.trust-url', methodName: 'bypassSecurityTrustUrl', framework: 'angular', severity: Severity.MEDIUM, apiLabel: 'DomSanitizer.bypassSecurityTrustUrl()' },
  { id: 'bypass.angular.trust-resource-url', methodName: 'bypassSecurityTrustResourceUrl', framework: 'angular', severity: Severity.HIGH, apiLabel: 'DomSanitizer.bypassSecurityTrustResourceUrl()' },
  { id: 'bypass.angular.trust-script', methodName: 'bypassSecurityTrustScript', framework: 'angular', severity: Severity.CRITICAL, apiLabel: 'DomSanitizer.bypassSecurityTrustScript()' },
  { id: 'bypass.angular.trust-style', methodName: 'bypassSecurityTrustStyle', framework: 'angular', severity: Severity.LOW, apiLabel: 'DomSanitizer.bypassSecurityTrustStyle()' },
];

/**
 * JSX / object-literal based bypasses handled by dedicated visitor logic:
 *   React: dangerouslySetInnerHTML={{ __html: value }}
 */
export const REACT_DANGEROUS_PROP = 'dangerouslySetInnerHTML';
export const REACT_DANGEROUS_KEY = '__html';

export class BypassRegistry {
  private readonly rules: BypassRule[];

  constructor(extraRules: readonly BypassRule[] = []) {
    this.rules = [...DEFAULT_BYPASSES, ...extraRules];
  }

  register(rule: BypassRule): void {
    this.rules.push(rule);
  }

  match(methodName: string): BypassRule | undefined {
    return this.rules.find((r) => r.methodName === methodName);
  }
}
