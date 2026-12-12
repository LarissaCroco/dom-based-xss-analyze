/**
 * SanitizerRegistry — dictionary of recognized hygiene functions.
 * When a tainted value is wrapped by one of these calls the taint label
 * is removed ("untaint"), attesting the flow as safe and suppressing
 * false positives.
 */

export interface SanitizerRule {
  readonly id: string;
  /**
   * Dot-path suffix of the callee, e.g. "DOMPurify.sanitize",
   * or a bare function name, e.g. "sanitizeHtml", "escapeHtml".
   */
  readonly calleePath: string;
  readonly label: string;
}

const DEFAULT_SANITIZERS: readonly SanitizerRule[] = [
  { id: 'sanitizer.dompurify', calleePath: 'DOMPurify.sanitize', label: 'DOMPurify.sanitize()' },
  { id: 'sanitizer.dompurify-lower', calleePath: 'dompurify.sanitize', label: 'dompurify.sanitize()' },
  { id: 'sanitizer.sanitize-html', calleePath: 'sanitizeHtml', label: 'sanitize-html' },
  { id: 'sanitizer.sanitize-html-alias', calleePath: 'sanitize', label: 'sanitize()' },
  { id: 'sanitizer.escape-html', calleePath: 'escapeHtml', label: 'escapeHtml()' },
  { id: 'sanitizer.lodash-escape', calleePath: '_.escape', label: 'lodash escape()' },
  { id: 'sanitizer.encodeURIComponent', calleePath: 'encodeURIComponent', label: 'encodeURIComponent()' },
  { id: 'sanitizer.angular.domsanitizer.sanitize', calleePath: 'sanitizer.sanitize', label: 'Angular DomSanitizer.sanitize()' },
];

export class SanitizerRegistry {
  private readonly rules: SanitizerRule[];

  constructor(extraRules: readonly SanitizerRule[] = []) {
    this.rules = [...DEFAULT_SANITIZERS, ...extraRules];
  }

  register(rule: SanitizerRule): void {
    this.rules.push(rule);
  }

  /**
   * Returns the matched sanitizer for a callee dot-path, if any. Matching
   * is suffix-tolerant, so "window.DOMPurify.sanitize" also satisfies the
   * rule "DOMPurify.sanitize".
   */
  match(calleePath: string): SanitizerRule | undefined {
    return this.rules.find(
      (rule) => rule.calleePath === calleePath || calleePath.endsWith(`.${rule.calleePath}`),
    );
  }
}
