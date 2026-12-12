#!/usr/bin/env node
/**
 * Build pipeline: TypeScript type-checking and esbuild bundling.
 * Produces two CommonJS bundles: the CLI and the public library API.
 * Runtime dependencies remain external to reduce bundle size.
 */

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const esbuild = require('esbuild');

const ROOT = path.resolve(__dirname, '..');
const DIST = path.join(ROOT, 'dist');
const ENTRIES = [
  { in: 'src/cli.ts', out: 'cli.js' },
  { in: 'src/index.ts', out: 'index.js' },
];

/**
 * Vue supports optional template engines that are not required
 * for our HTML template analysis. Keep them external to avoid
 * resolving unnecessary dependencies during bundling.
 */
const VUE_OPTIONAL_TEMPLATE_ENGINES = [
  'atpl', 'babel-core', 'bracket-template', 'coffee-script', 'dot',
  'dustjs-linkedin', 'eco', 'ect', 'ejs', 'haml-coffee', 'hamlet', 'hamljs',
  'handlebars', 'hogan.js', 'htmling', 'jazz', 'jqtpl', 'just', 'liquor',
  'lodash', 'marko', 'mote', 'mustache', 'plates', 'ractive', 'react',
  'react-dom/server', 'slm', 'squirrelly', 'teacup/lib/express', 'templayed',
  'toffee', 'twig', 'twing', 'underscore', 'vash', 'velocityjs', 'walrus',
  'whiskers',
];

function clean() {
  fs.rmSync(DIST, { recursive: true, force: true });
}

function typecheck() {
  console.log('[build] type-checking...');
  // esbuild transpiles TypeScript but does not perform type-checking.
  execFileSync('npx', ['tsc', '-p', 'tsconfig.json', '--noEmit'], {
    cwd: ROOT,
    stdio: 'inherit',
  });
}

async function bundle() {
  console.log('[build] bundling with esbuild...');
  fs.mkdirSync(DIST, { recursive: true });
  for (const entry of ENTRIES) {
    await esbuild.build({
      entryPoints: [path.join(ROOT, entry.in)],
      outfile: path.join(DIST, entry.out),
      bundle: true,
      platform: 'node',
      target: 'node22',
      format: 'cjs',
      // Avoid embedding large runtime dependencies in each bundle.
      external: [
        'typescript',
        '@vue/compiler-sfc',
        '@vue/compiler-dom',
        '@vue/compiler-core',
        '@vue/shared',
        ...VUE_OPTIONAL_TEMPLATE_ENGINES,
      ],
      minify: true,
      sourcemap: false,
      legalComments: 'none',
    });
  }
}

async function main() {
  clean();
  typecheck();
  await bundle();
  // Ensure the CLI can be invoked directly as an executable.
  fs.chmodSync(path.join(DIST, 'cli.js'), 0o755);
  console.log('[build] done -> dist/');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
