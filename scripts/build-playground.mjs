import esbuild from 'esbuild';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');

await esbuild.build({
  entryPoints: [path.join(root, 'src', 'browser.ts')],
  bundle: true,
  minify: true,
  format: 'iife',
  platform: 'browser',
  target: ['es2022'],
  outfile: path.join(root, 'docs', 'guard-bundle.js'),
  define: {
    global: 'globalThis',
    'process.env.NODE_ENV': '"production"',
  },
  banner: {
    js: 'globalThis.process=globalThis.process||{env:{NODE_ENV:"production"},version:"",browser:true,nextTick:(f)=>Promise.resolve().then(f)};',
  },
});

console.log('Built docs/guard-bundle.js cleanly');
