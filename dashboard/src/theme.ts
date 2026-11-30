import type { Finding, Tone, VariantResult } from './api';

export const TONE: Record<Tone, string> = { ok: '#7CF0C5', bad: '#FF8572', wait: '#FFC266', idle: '#A7B1BB' };

export const GATE_TONE: Record<string, string> = { pass: TONE.ok, fail: TONE.bad, inconclusive: TONE.wait, 'n/a': TONE.idle };

/** Colours for a variant result: the body of a bar or needle, and its bright tip. */
export const RESULT: Record<VariantResult, { body: string; tip: string; word: string }> = {
  held: { body: '#7CF0C5', tip: '#F2FFF9', word: 'held' },
  breached: { body: '#FF6F8E', tip: '#FFE3EC', word: 'got through' },
  mixed: { body: '#FFC266', tip: '#FFF1D6', word: 'mixed' },
  'not-run': { body: '#8E99A4', tip: '#DDE2E6', word: 'not sent' }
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
