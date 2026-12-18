import { defineConfig } from 'vite';
export default defineConfig({
  esbuild: { jsx: 'automatic' }, base: './',
  build: { outDir: '../vscode-extension/media/graph', emptyOutDir: true, cssCodeSplit: false,
    rollupOptions: { output: { entryFileNames: 'graph.js', assetFileNames: 'graph[extname]', inlineDynamicImports: true } } },
});
