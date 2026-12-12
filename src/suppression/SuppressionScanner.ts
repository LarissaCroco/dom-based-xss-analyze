/**
 * SuppressionScanner — declarative opt-out ("silenciamento local").
 *
 * A directive comment placed IMMEDIATELY before the flagged statement
 * suppresses findings on the next line:
 *
 *   // sast-ignore-next-line: xss-sanitized-externally
 *   container.innerHTML = value;
 *
 * An optional reason/rule tag after ":" is captured and kept on the
 * directive, so the reason travels with the code that opted out.
 * Suppression can be scoped to a rule id; a bare directive suppresses
 * every rule on that line.
 */

import ts from 'typescript';

const DIRECTIVE_PATTERN = /sast-ignore-next-line(?:\s*:\s*(?<reason>[^\r\n*]+))?/;

export interface SuppressionDirective {
  /** 1-based line the directive comment sits on. */
  readonly directiveLine: number;
  /** 1-based line whose findings are suppressed (directiveLine + 1). */
  readonly suppressedLine: number;
  readonly reason?: string;
}

export class SuppressionIndex {
  private readonly byLine = new Map<number, SuppressionDirective>();
  private hits = 0;

  add(directive: SuppressionDirective): void {
    this.byLine.set(directive.suppressedLine, directive);
  }

  /** True (and counted) when a finding on `line` must be silenced. */
  shouldSuppress(line: number): boolean {
    if (!this.byLine.has(line)) return false;
    this.hits++;
    return true;
  }

  get suppressedCount(): number {
    return this.hits;
  }
}

export class SuppressionScanner {
  /** Scans raw source text once and indexes every directive. */
  scan(sourceFile: ts.SourceFile): SuppressionIndex {
    return this.scanText(sourceFile.getFullText());
  }

  /**
   * Same directive scan over raw text, independent of the TS AST — used
   * for Vue SFC files, where a suppression comment may sit inside the
   * `<template>` block using HTML comment syntax (`<!-- ... -->`) rather
   * than a JS comment, in addition to `//`/`/*` inside `<script>`.
   */
  scanText(text: string): SuppressionIndex {
    const index = new SuppressionIndex();
    const lines = text.split(/\r?\n/);

    lines.forEach((lineText, i) => {
      const trimmed = lineText.trim();
      const isComment =
        trimmed.startsWith('//') ||
        trimmed.startsWith('/*') ||
        trimmed.startsWith('*') ||
        trimmed.startsWith('<!--');
      if (!isComment) return;

      const match = DIRECTIVE_PATTERN.exec(trimmed);
      if (!match) return;

      index.add({
        directiveLine: i + 1,
        suppressedLine: i + 2, // "immediately before" => next physical line
        reason: match.groups?.reason?.trim(),
      });
    });

    return index;
  }
}
