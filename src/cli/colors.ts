/**
 * Shared ANSI color helpers — single source of truth so the reporter,
 * the per-file progress feed, and status messages all use the same
 * palette and the same "is this actually a terminal" check, instead of
 * each module re-deciding independently whether color is safe to print.
 *
 * `NO_COLOR` (https://no-color.org) is honored in addition to the TTY
 * check, since a piped/CI terminal can still report isTTY in some setups.
 */

const RESET = '\x1b[0m';

export const CODES = {
  bold: '\x1b[1m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
  gray: '\x1b[90m',
  white: '\x1b[97m',
  bgGreen: '\x1b[42m',
  bgRed: '\x1b[41m',
} as const;

export type ColorName = keyof typeof CODES;

export function supportsColor(stream: NodeJS.WriteStream = process.stdout): boolean {
  return Boolean(stream.isTTY) && !process.env.NO_COLOR;
}

/** Returns a `(name, text) => string` tagger bound to whether color is safe to emit right now. */
export function colorizer(useColor: boolean = supportsColor()) {
  return (name: ColorName, text: string): string => (useColor ? `${CODES[name]}${text}${RESET}` : text);
}

/** Jest-style solid pill (e.g. ` PASS `/` FAIL `), used for the per-file progress line. */
export function badge(useColor: boolean, kind: 'pass' | 'fail', text: string): string {
  if (!useColor) return `[${text}]`;
  const bg = kind === 'pass' ? CODES.bgGreen : CODES.bgRed;
  return `${bg}${CODES.white}${CODES.bold} ${text} ${RESET}`;
}
