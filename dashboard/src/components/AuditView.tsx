import { useState } from 'react';
import type { AssessmentView } from '../api';
import { eventWords } from '../plain';
import { TONE, clock, shortHash, toneOf } from '../theme';
import { Term } from './ui';

/** The hash-chained audit log for this assessment, with the chain check the server ran. */
export function AuditView({ view }: { view: AssessmentView }) {
  const [filter, setFilter] = useState<string>('all');
  const byId = new Map(view.findings.map((f) => [f.id, f]));
  const rows = view.audit.filter((a) => filter === 'all' || a.finding_id === filter || !a.finding_id);
  const chain = view.integrity;
  return (
    <section className="audit panel scroll in" aria-label="Audit log">
      <div className="audit-head">
        <div>
          <h1>Audit log</h1>
          <p className="muted">
            {rows.length} entries. Each one carries the hash of the one before it.{' '}
            {chain.chain_ok ? `The whole chain of ${chain.chain_rows ?? 0} entries checks out.` : `The chain is broken at entry ${chain.broken_at_seq ?? '?'}: ${chain.reason ?? 'no reason recorded'}.`}
          </p>
        </div>
        <div className="chips" role="group" aria-label="Filter by finding">
          {[['all', 'All'] as const, ...view.findings.map((f) => [f.id, f.title] as const)].map(([id, label]) => (
            <button key={id} type="button" className={`chip tap${filter === id ? ' is-on' : ''}`} aria-pressed={filter === id} onClick={() => setFilter(id)}>{label}</button>
          ))}
        </div>
      </div>
      {!chain.chain_ok && <p className="broken" role="alert">Do not rely on this log until the break is explained</p>}
      <table className="chain-table">
        <thead>
          <tr><th aria-label="Chain" /><th>Time</th><th>Event</th><th>Finding</th><th className="right-align">Hash</th></tr>
        </thead>
        <tbody>
          {rows.map((a, i) => {
            const f = a.finding_id ? byId.get(a.finding_id) : undefined;
            const c = f ? toneOf(f) : TONE.idle;
            return (
              <tr key={a.seq}>
                <td className="link-cell" aria-hidden="true">
                  {i < rows.length - 1 && <span className="link-line" />}
                  <span className="link-dot" style={{ background: c }} />
                </td>
                <td className="muted tabular" title={a.at}>{clock(a.at)}</td>
                <td><Term tip={a.kind}>{eventWords(a.kind)}</Term></td>
                <td className="muted">{f?.title ?? (a.finding_id ? a.finding_id : 'Assessment')}</td>
                <td className="mono muted right-align" title={a.hash}>{shortHash(a.hash)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </section>
  );
}
