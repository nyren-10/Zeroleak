import { defineConfig } from 'vite';
import { resolve } from 'path';

// Content scripts in Manifest V3 work most reliably as a single self-contained IIFE bundle
export default defineConfig({
  build: {
    outDir: 'dist',
    emptyOutDir: false,
    lib: {
      entry: resolve(__dirname, 'src/content/index.ts'),
      name: 'ZeroLeakContent',
      formats: ['iife'],
      fileName: () => 'content.js',
    },
    rollupOptions: {
      output: {
        extend: true,
      },
    },
  },
});
