import type { ReactNode } from 'react';

export type View = 'overview' | 'proof' | 'audit';

/** A result is a small dot in its semantic colour. Icons and text keep their neutral text roles. */
export function StatusDot({ color }: { color: string }) {
  return <span className="status-dot" style={{ background: color }} aria-hidden="true" />;
}

export function Notice({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="notice panel" role="status">
      <p className="notice-title">{title}</p>
      <div className="notice-body">{children}</div>
    </div>
  );
}
