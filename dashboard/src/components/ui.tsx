import type { ReactNode } from 'react';
import type { Tone } from '../api';
import { glyph } from '../theme';

export type View = 'overview' | 'proof' | 'audit';

export function StatusIcon({ color, d, size = 28 }: { color: string; d: string; size?: number }) {
  return (
    <span className="status-icon" style={{ width: size, height: size, borderColor: color, color }}>
      <svg width={size * 0.46} height={size * 0.46} viewBox="-6 -6 12 12" aria-hidden="true">
        <path d={d} fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    </span>
  );
}

export function ToneIcon({ tone, color, size }: { tone: Tone; color: string; size?: number }) {
  return <StatusIcon color={color} d={glyph(tone)} size={size} />;
}

const RAIL: { view: View; label: string; d: string }[] = [
  { view: 'overview', label: 'Overview', d: 'M12 3v3 M12 18v3 M3 12h3 M18 12h3 M5.6 5.6l2.1 2.1 M16.3 16.3l2.1 2.1 M18.4 5.6l-2.1 2.1 M7.7 16.3l-2.1 2.1 M9 12a3 3 0 1 0 6 0a3 3 0 1 0 -6 0' },
  { view: 'proof', label: 'Proof', d: 'M4 12a2 2 0 1 0 4 0a2 2 0 1 0 -4 0 M16 6a2 2 0 1 0 4 0a2 2 0 1 0 -4 0 M16 18a2 2 0 1 0 4 0a2 2 0 1 0 -4 0 M8 12h3l5-5.2 M11 12l5 5.2' },
  { view: 'audit', label: 'Audit log', d: 'M5 6.5h14 M5 12h14 M5 17.5h9' }
];

export function Rail({ view, onView }: { view: View; onView: (v: View) => void }) {
  return (
    <nav className="rail glass" aria-label="Views">
      {RAIL.map((r) => (
        <button key={r.view} type="button" className={`rail-btn tap${view === r.view ? ' is-on' : ''}`} aria-label={r.label}
          aria-current={view === r.view ? 'page' : undefined} onClick={() => onView(r.view)}>
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.7} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d={r.d} />
          </svg>
          <span className="tip" aria-hidden="true">{r.label}</span>
        </button>
      ))}
    </nav>
  );
}

export function Panel({ className = '', children, label }: { className?: string; children: ReactNode; label: string }) {
  return (
    <section className={`glass ${className}`} aria-label={label}>
      {children}
    </section>
  );
}

export function Notice({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="notice glass" role="status">
      <p className="notice-title">{title}</p>
      <div className="notice-body">{children}</div>
    </div>
  );
}
