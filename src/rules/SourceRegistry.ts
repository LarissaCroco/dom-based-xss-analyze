/**
 * SourceRegistry — catalog of APIs / expressions considered UNTRUSTED input.
 *
 * Open/Closed Principle: new sources are registered as data, never by
 * modifying the traversal engine. Framework packs (Angular / React / Vue)
 * are plain data extensions of the same registry.
 */

export interface SourceRule {
  /** Stable identifier, e.g. "browser.location.search". */
  readonly id: string;
  /**
   * Dot-path matched against a PropertyAccessExpression chain,
   * e.g. "location.search", "document.URL", "this.$route.query".
   * A leading "*" segment matches any receiver ("*.searchParams.get").
   */
  readonly path: string;
  /** Whether the match refers to a property read or a method call result. */
  readonly matchKind: 'property' | 'call';
  /** Human-readable label used in reports. */
  readonly label: string;
}

const BROWSER_SOURCES: readonly SourceRule[] = [
  { id: 'browser.location.search', path: 'location.search', matchKind: 'property', label: 'URL query string (location.search)' },
  { id: 'browser.location.hash', path: 'location.hash', matchKind: 'property', label: 'URL fragment (location.hash)' },
  { id: 'browser.location.href', path: 'location.href', matchKind: 'property', label: 'Full URL (location.href)' },
  { id: 'browser.location.pathname', path: 'location.pathname', matchKind: 'property', label: 'URL path (location.pathname)' },
  { id: 'browser.document.url', path: 'document.URL', matchKind: 'property', label: 'Document URL (document.URL)' },
  { id: 'browser.document.referrer', path: 'document.referrer', matchKind: 'property', label: 'Referrer header (document.referrer)' },
  { id: 'browser.document.cookie', path: 'document.cookie', matchKind: 'property', label: 'Cookies (document.cookie)' },
  { id: 'browser.window.name', path: 'window.name', matchKind: 'property', label: 'Window name (window.name)' },
  { id: 'browser.urlsearchparams.get', path: '*.searchParams.get', matchKind: 'call', label: 'URLSearchParams.get()' },
  { id: 'browser.input.value', path: '*.value', matchKind: 'property', label: 'DOM input value (element.value)' },
  { id: 'browser.localstorage.get', path: 'localStorage.getItem', matchKind: 'call', label: 'localStorage.getItem()' },
  { id: 'browser.sessionstorage.get', path: 'sessionStorage.getItem', matchKind: 'call', label: 'sessionStorage.getItem()' },
];

const ANGULAR_SOURCES: readonly SourceRule[] = [
  { id: 'angular.route.queryparams', path: '*.snapshot.queryParams', matchKind: 'property', label: 'Angular ActivatedRoute queryParams' },
  { id: 'angular.route.params', path: '*.snapshot.params', matchKind: 'property', label: 'Angular ActivatedRoute params' },
  { id: 'angular.route.paramMap.get', path: '*.snapshot.paramMap.get', matchKind: 'call', label: 'Angular paramMap.get()' },
];

const VUE_SOURCES: readonly SourceRule[] = [
  { id: 'vue.route.query', path: 'this.$route.query', matchKind: 'property', label: 'Vue Router route.query' },
  { id: 'vue.route.params', path: 'this.$route.params', matchKind: 'property', label: 'Vue Router route.params' },
  // Template expressions never use `this.` — `$route` resolves directly
  // off the component instance there (unlike inside <script>).
  { id: 'vue.template.route.query', path: '$route.query', matchKind: 'property', label: 'Vue Router route.query' },
  { id: 'vue.template.route.params', path: '$route.params', matchKind: 'property', label: 'Vue Router route.params' },
];

const REACT_SOURCES: readonly SourceRule[] = [
  // useSearchParams()[0].get(...) resolves through *.searchParams.get in practice;
  // props are handled heuristically by identifier-name rules below.
];

/** Identifier names that, when read as variables, are treated as tainted. */
const TAINTED_IDENTIFIER_HINTS: readonly string[] = ['userInput', 'untrustedInput'];

export class SourceRegistry {
  private readonly rules: SourceRule[];
  private readonly identifierHints: Set<string>;

  constructor(extraRules: readonly SourceRule[] = [], extraIdentifierHints: readonly string[] = []) {
    this.rules = [...BROWSER_SOURCES, ...ANGULAR_SOURCES, ...VUE_SOURCES, ...REACT_SOURCES, ...extraRules];
    this.identifierHints = new Set([...TAINTED_IDENTIFIER_HINTS, ...extraIdentifierHints]);
  }

  register(rule: SourceRule): void {
    this.rules.push(rule);
  }

  /**
   * Attempts to match a dot-path (e.g. "window.location.search") against
   * every registered source rule. Matching is suffix-tolerant so that
   * "window.location.search" satisfies the rule path "location.search".
   */
  match(dotPath: string, isCall: boolean): SourceRule | undefined {
    return this.rules.find((rule) => {
      if ((rule.matchKind === 'call') !== isCall) return false;
      return SourceRegistry.pathMatches(rule.path, dotPath);
    });
  }

  isTaintedIdentifierHint(name: string): boolean {
    return this.identifierHints.has(name);
  }

  private static pathMatches(rulePath: string, actualPath: string): boolean {
    const ruleSegs = rulePath.split('.');
    const actualSegs = actualPath.split('.');
    if (actualSegs.length < ruleSegs.length) return false;

    // Compare from the right (suffix match); "*" consumes exactly one segment.
    for (let i = 1; i <= ruleSegs.length; i++) {
      const ruleSeg = ruleSegs[ruleSegs.length - i];
      const actualSeg = actualSegs[actualSegs.length - i];
      if (ruleSeg === '*') continue;
      if (ruleSeg !== actualSeg) return false;
    }
    return true;
  }
}
