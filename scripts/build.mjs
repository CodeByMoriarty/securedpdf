import { build } from 'esbuild';

// Optional peers stay external: they are loaded lazily at runtime.
const peers = [
  '@cantoo/pdf-lib',
  '@signpdf/signpdf',
  '@signpdf/signer-p12',
  '@signpdf/placeholder-plain',
  'node-forge',
];

// CommonJS build for require() consumers.
await build({
  entryPoints: ['src/index.js'],
  outfile: 'dist/index.cjs',
  bundle: true,
  platform: 'node',
  format: 'cjs',
  target: 'node18',
  external: [...peers, 'pdfkit', 'qrcode'],
});

// Browser build: generation features (pdfkit/qrcode are bundled by the
// consumer's bundler; signing/existing-PDF peers stay external and
// Node-oriented). node:* imports are dynamic and only reached from
// save()/file-path APIs, which throw in the browser if called.
await build({
  entryPoints: ['src/index.js'],
  outfile: 'dist/browser.mjs',
  bundle: true,
  platform: 'browser',
  format: 'esm',
  target: 'es2022',
  external: [...peers, 'pdfkit', 'qrcode', 'node:*'],
});
console.log('built dist/index.cjs + dist/browser.mjs');
