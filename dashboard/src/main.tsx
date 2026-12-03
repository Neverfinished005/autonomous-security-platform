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

const root = document.getElementById('root');
if (!root) throw new Error('missing #root');
createRoot(root).render(
  <StrictMode>
    <AuthGate>
      <App />
    </AuthGate>
  </StrictMode>
);
