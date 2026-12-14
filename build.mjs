import { build } from 'esbuild';
import { mkdir, copyFile, readFile, writeFile } from 'node:fs/promises';

await mkdir('dist/pkg', { recursive: true });
const result = await build({
    entryPoints: ['src/widget.js', 'src/style.css'],
    outdir: 'dist',
    bundle: true,
    splitting: true,
    format: 'esm',
    minify: true,
    legalComments: 'external',
    target: 'es2022',
    metafile: true,
    entryNames: '[name]-[hash]',
    define: { 'process.env.NODE_ENV': '"production"' },
});
let html = await readFile('src/index.html', 'utf8');
for (const [file, info] of Object.entries(result.metafile.outputs)) {
    if (info.entryPoint) html = html.replace('./' + info.entryPoint.slice(4), './' + file.slice(5));
}
await writeFile('dist/index.html', html);
// The official browser bindings resolve this file relative to import.meta.url.
const wasm = 'pkg/matrix_sdk_crypto_wasm_bg.wasm';
await copyFile('node_modules/@matrix-org/matrix-sdk-crypto-wasm/' + wasm, 'dist/' + wasm);
