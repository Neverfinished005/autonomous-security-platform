import { useId, useSyncExternalStore, type ReactNode } from 'react';
import type { Finding } from '../api';
import { TONE, accent } from '../theme';

export type View = 'overview' | 'proof' | 'audit';

/*
 * Three layouts, not one layout scaled: wide puts the list, the proof and the finding side by side; tablet
 * keeps the rail and pairs the list with one detail column; phone is list first, with a detail screen
 * per finding and the views in a tab bar at the bottom, in reach of a thumb.
 */
export type Layout = 'wide' | 'tablet' | 'phone';
const PHONE = '(max-width: 720px)';
const TABLET = '(max-width: 1100px)';
function readLayout(): Layout {
  if (typeof matchMedia !== 'function') return 'wide';
  return matchMedia(PHONE).matches ? 'phone' : matchMedia(TABLET).matches ? 'tablet' : 'wide';
}
function watchLayout(change: () => void): () => void {
  const lists = [matchMedia(PHONE), matchMedia(TABLET)];
  for (const m of lists) m.addEventListener('change', change);
  return () => { for (const m of lists) m.removeEventListener('change', change); };
}
export const useLayout = (): Layout => useSyncExternalStore(watchLayout, readLayout, () => 'wide');

/** A result is a small dot in its semantic colour. Icons and text keep their neutral text roles. */
export function StatusDot({ color }: { color: string }) {
  return <span className="status-dot" style={{ background: color }} aria-hidden="true" />;
}

/*
 * A finding's state as a small line icon whose shape says what happened: a pull request to review, a person
 * to check, a failed fix, a merge. Colour is kept for findings that need someone; settled ones are neutral,
 * so the list's colour points only at work. The words beside it carry the same meaning for screen readers.
 */
const STATE: Record<string, string> = {
  pr: 'M6 3v12 M6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6z M18 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6z M18 15V9a3 3 0 0 0-3-3h-4 M13 3.5 10.5 6 13 8.5',
  merged: 'M6 3v18 M6 9a9 9 0 0 0 9 9 M18 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6z M6 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6z',
  person: 'M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z M4 21a8 8 0 0 1 16 0',
  failed: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z M9 9l6 6 M15 9l-6 6',
  unknown: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6 M12 17h.01',
  back: 'M4 9h11a5 5 0 0 1 0 10H9 M8 5 4 9l4 4',
  clock: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z M12 7v5l3 2',
  off: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z M8 12h8',
};
function stateOf(f: Finding): string {
  switch (f.outcome.key) {
    case 'review': return 'pr';
    case 'merged': return 'merged';
    case 'escalated': return f.variants.result === 'breached' ? 'failed' : 'person';
    case 'rejected': return 'failed';
    case 'inconclusive': return 'unknown';
    case 'rolled-back': return 'back';
    case 'running': case 'interrupted': return 'clock';
    default: return 'off';
  }
}
export function StateIcon({ finding }: { finding: Finding }) {
  const color = !finding.outcome.needs_you ? undefined : finding.outcome.key === 'review' ? accent() : TONE[finding.outcome.tone];
  return (
    <svg className="state-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.6}
      strokeLinecap="round" strokeLinejoin="round" style={color ? { color } : undefined} aria-hidden="true">
      <path d={STATE[stateOf(finding)]} />
    </svg>
  );
}

export function Notice({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="notice panel" role="status">
      <p className="notice-title">{title}</p>
      <div className="notice-body">{children}</div>
    </div>
  );
}

/**
 * A plain word with its technical name a hover or a focus away, for engineers. The tip is a real element
 * named by aria-describedby, so screen readers read it too, and it works from the keyboard.
 */
export function Term({ tip, children, className = '' }: { tip: string; children: ReactNode; className?: string }) {
  const id = useId();
  return (
    <span className={`term ${className}`} tabIndex={0} aria-describedby={id}>
      {children}
      <span className="term-tip" role="tooltip" id={id}>{tip}</span>
    </span>
  );
}
