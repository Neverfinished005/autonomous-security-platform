import type { Finding, Tone, VariantResult } from './api';

/*
 * Colours for scripts and canvases. The stylesheet holds the same palette as variables; these read the
 * current theme (html[data-theme]) each time they are used, so a component picks up a theme change on its
 * next render and a canvas on its next frame.
 */
export type ThemeName = 'dark' | 'light';
export const themeName = (): ThemeName => (typeof document !== 'undefined' && document.documentElement.dataset.theme === 'light' ? 'light' : 'dark');

const THEME_KEY = 'autosp-theme';

/** The saved choice, else dark: the light theme is opt-in, for presenting. */
export function initialTheme(): ThemeName {
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === 'light' || saved === 'dark') return saved;
  } catch { /* storage can be unavailable; use the default */ }
  return 'dark';
}

/** Puts a theme on the page and remembers it for this browser. */
export function applyTheme(t: ThemeName, remember: boolean): void {
  document.documentElement.dataset.theme = t;
  if (!remember) return;
  try { localStorage.setItem(THEME_KEY, t); } catch { /* not remembered; the choice still holds for this visit */ }
}

const pick = (dark: string, light: string) => (themeName() === 'light' ? light : dark);

/** The one accent: the sky blue of the autosp poster. Used for the selection, the primary action and the patch line. */
export const accent = () => pick('#4C9EF0', '#1F6FD1');

/** Semantic colours, toned to sit inside each theme's ramp. They only ever mean a result. */
export const TONE: Record<Tone, string> = {
  get ok() { return pick('#4CC38A', '#17834F'); },
  get bad() { return pick('#E5484D', '#C62A30'); },
  get wait() { return pick('#D9A441', '#8F5C05'); },
  get idle() { return pick('#85858B', '#73737B'); },
};

export const GATE_TONE: Record<string, string> = {
  get pass() { return TONE.ok; }, get fail() { return TONE.bad; }, get inconclusive() { return TONE.wait; }, get 'n/a'() { return TONE.idle; },
};

/** Neutrals for canvases: text roles, surfaces, and the light-on-dark ink at any alpha. */
export const INK = {
  get t1() { return pick('#EDEDED', '#17171A'); },
  get t2() { return pick('#A1A1A6', '#45454D'); },
  get t3() { return pick('#85858B', '#5C5C65'); },
  get bg() { return pick('#141415', '#F3F3F1'); },
  get raised() { return pick('#232325', '#FFFFFF'); },
  a(alpha: number) { return pick(`rgba(237,237,237,${alpha})`, `rgba(24,24,27,${alpha})`); },
};

/** Colours for a variant result: the mark itself, and the neutral it sits on. */
export const RESULT: Record<VariantResult, { body: string; tip: string; word: string }> = {
  held: { get body() { return TONE.ok; }, get tip() { return INK.t1; }, word: 'held' },
  breached: { get body() { return TONE.bad; }, get tip() { return INK.t1; }, word: 'got through' },
  mixed: { get body() { return TONE.wait; }, get tip() { return INK.t1; }, word: 'mixed' },
  'not-run': { get body() { return TONE.idle; }, get tip() { return INK.t2; }, word: 'not sent' },
};

export function toneOf(f: Finding): string {
  return TONE[f.outcome.tone];
}

/** Icon path for a status, drawn in a -6..6 viewBox. */
export function glyph(tone: Tone | 'you'): string {
  switch (tone) {
    case 'ok':
      return 'M-4 0.4 L-1.2 3.2 L4.4 -3';
    case 'bad':
      return 'M0 -4.2 L4.4 3.6 L-4.4 3.6 Z';
    case 'wait':
      return 'M0 -4 V1 M0 3.8 V3.9';
    case 'you':
      return 'M0 -4.4 a2.2 2.2 0 1 1 0 4.4 a2.2 2.2 0 1 1 0 -4.4 M-4.2 4.6 a4.2 3.4 0 0 1 8.4 0';
    default:
      return 'M-3.6 0 H3.6';
  }
}

export function gateGlyph(status: string): string {
  return glyph(status === 'pass' ? 'ok' : status === 'fail' ? 'bad' : status === 'inconclusive' ? 'wait' : 'idle');
}

export function shortHash(h: string | null | undefined, n = 4): string {
  if (!h) return 'not recorded';
  return h.length > n * 2 + 1 ? `${h.slice(0, n)}…${h.slice(-n)}` : h;
}

export function clock(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

export function day(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' });
}

/** The number of needles or bars for a finding's Gate 2, and the text for each when it is known. */
export function variantItems(f: Finding): { n: number; texts: (string | null)[] } {
  const v = f.variants;
  const n = v.expected || v.payloads.length;
  const known = v.payloads.length === n;
  return { n, texts: Array.from({ length: n }, (_, i) => (known ? v.payloads[i] ?? null : null)) };
}
