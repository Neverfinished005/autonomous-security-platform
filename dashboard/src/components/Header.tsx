import { snapshot, type AssessmentSummary, type AssessmentView } from '../api';
import { day } from '../theme';

interface Props {
  assessments: AssessmentSummary[];
  current: string | null;
  onPick: (id: string) => void;
  view: AssessmentView | null;
  query: string;
  onQuery: (q: string) => void;
}

export function Header({ assessments, current, onPick, view, query, onQuery }: Props) {
  const chain = view?.integrity;
  const ok = chain?.chain_ok === true;
  return (
    <header className="header">
      <span className="wordmark">autosp</span>
      <span className="byline">by Nexarise</span>
      <span className="divider" aria-hidden="true" />
      {assessments.length > 0 && (
        <label className="select glass">
          <span className="sr-only">Assessment</span>
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" aria-hidden="true">
            <path d="M6 3v12 M18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6z M6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6z M18 9a9 9 0 0 1-9 9" />
          </svg>
          <select value={current ?? ''} onChange={(e) => onPick(e.target.value)}>
            {assessments.map((a) => (
              <option key={a.id} value={a.id}>
                {a.project} · {a.id} · {day(a.created_at)}
              </option>
            ))}
          </select>
        </label>
      )}
      {chain && (
        <span className={`chain ${ok ? 'is-ok' : 'is-bad'}`} title={chain.chain_head_sha256 ? `Chain head ${chain.chain_head_sha256}` : undefined}>
          <span className="dot" aria-hidden="true" />
          {ok ? `Audit chain verified, ${chain.chain_rows ?? 0} entries` : `Audit chain broken at entry ${chain.broken_at_seq ?? '?'}`}
        </span>
      )}
      {snapshot && <span className="snap" title={`Taken ${snapshot.taken_at}`}>Snapshot, read-only</span>}
      <span className="grow" />
      <label className="search glass">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.9} strokeLinecap="round" aria-hidden="true">
          <circle cx="11" cy="11" r="6.5" />
          <path d="m20 20-4.2-4.2" />
        </svg>
        <input type="search" aria-label="Search findings" placeholder="Search findings" value={query} onChange={(e) => onQuery(e.target.value)} />
      </label>
    </header>
  );
}
