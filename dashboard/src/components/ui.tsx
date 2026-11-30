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
