import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// In development the API runs separately: `python -m autosp dashboard --tenant <id>` on port 8787.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { '/api': 'http://127.0.0.1:8787', '/auth': 'http://127.0.0.1:8787' } },
  // assetsInlineLimit 0: every font ships as a file, since the server's CSP (font-src 'self') blocks data: fonts
  build: { outDir: 'dist', emptyOutDir: true, sourcemap: false, assetsInlineLimit: 0 }
});
