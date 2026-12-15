import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import '@fontsource-variable/inter/opsz.css';          // Inter with optical sizes: text and display cuts, like SF Pro
import '@fontsource-variable/jetbrains-mono';
import './styles.css';
import { App } from './App';
import { AuthGate } from './components/SignIn';
import { applyTheme, initialTheme } from './theme';

// before the first render, so nothing paints in the wrong theme
applyTheme(initialTheme(), false);

/*
 * Installed-app shell. Registered in production only: under `vite dev` a worker would answer with its
 * stored copies and hide the edit you just made. It caches the shell and the hashed assets, never the
 * signed-in /api or /auth responses — see public/sw.js.
 */
if ('serviceWorker' in navigator && import.meta.env.PROD) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('/sw.js').catch(() => {
      /* no offline shell: the app still works online, so there is nothing to tell the user */
    });
  });
}

const root = document.getElementById('root');
if (!root) throw new Error('missing #root');
createRoot(root).render(
  <StrictMode>
    <AuthGate>
      <App />
    </AuthGate>
  </StrictMode>
);
