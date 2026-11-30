import type { Finding, Tone, VariantResult } from './api';

/** The one accent: the sky blue of the autosp poster. Used for the selection, the primary action and the patch line. */
export const ACCENT = '#4C9EF0';

/** Semantic colours, toned to sit inside the graphite ramp. They only ever mean a result. */
export const TONE: Record<Tone, string> = { ok: '#4CC38A', bad: '#E5484D', wait: '#D9A441', idle: '#85858B' };

export const GATE_TONE: Record<string, string> = { pass: TONE.ok, fail: TONE.bad, inconclusive: TONE.wait, 'n/a': TONE.idle };

/** Colours for a variant result: the mark itself, and the neutral it sits on. */
export const RESULT: Record<VariantResult, { body: string; tip: string; word: string }> = {
  held: { body: '#4CC38A', tip: '#EDEDED', word: 'held' },
  breached: { body: '#E5484D', tip: '#EDEDED', word: 'got through' },
  mixed: { body: '#D9A441', tip: '#EDEDED', word: 'mixed' },
  'not-run': { body: '#85858B', tip: '#A1A1A6', word: 'not sent' }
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
