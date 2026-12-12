/**
 * ElementTypeTracker — a second, independent tracking dimension from
 * TaintTracker. TaintTracker answers "is this VALUE dangerous"; this
 * answers "what KIND of DOM element does this local variable point to"
 * (e.g. `const s = document.createElement('script')` -> s is 'script').
 *
 * Needed by sinks like `.src`, where the risk depends on the receiver's
 * element type, not on the property name alone (`<img>.src` isn't the
 * same vector as `<script>.src`).
 */
export class ElementTypeTracker {
  private readonly table = new Map<string, string>();

  markElementType(symbol: string, elementType: string): void {
    this.table.set(symbol, elementType);
  }

  lookup(symbol: string): string | undefined {
    return this.table.get(symbol);
  }
}
