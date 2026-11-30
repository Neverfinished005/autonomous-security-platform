import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// In development the API runs separately: `python -m autosp dashboard --tenant <id>` on port 8787.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { '/api': 'http://127.0.0.1:8787' } },
  build: { outDir: 'dist', emptyOutDir: true, sourcemap: false }
});
