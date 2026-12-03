import { useState, type RefObject } from 'react';
import { SearchHints } from './SearchHints';
import { snapshot, type AssessmentSummary, type AssessmentView } from '../api';
import { day, type ThemeName } from '../theme';

interface Props {
  assessments: AssessmentSummary[];
  current: string | null;
  onPick: (id: string) => void;
  view: AssessmentView | null;
  query: string;
  onQuery: (q: string) => void;
  searchRef: RefObject<HTMLInputElement>;
  theme: ThemeName;
  onTheme: () => void;
  onPrint: () => void;
}

export function Header({ assessments, current, onPick, view, query, onQuery, searchRef, theme, onTheme, onPrint }: Props) {
  const chain = view?.integrity;
  const [open, setOpen] = useState(false);
  const ok = chain?.chain_ok === true;
  return (
    <header className="header">
      {assessments.length > 0 && (
        <label className="select control">
          <span className="sr-only">Assessment</span>
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" aria-hidden="true">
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
      <div className="search-wrap"
        onFocus={() => setOpen(true)}
        onBlur={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setOpen(false); }}>
        <label className="search control">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" aria-hidden="true">
            <circle cx="11" cy="11" r="6.5" />
            <path d="m20 20-4.2-4.2" />
          </svg>
          <input ref={searchRef} type="search" aria-label="Search findings" placeholder="Search findings" value={query}
            aria-controls="search-hints" aria-expanded={open}
            onChange={(e) => onQuery(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Escape' && !query) e.currentTarget.blur(); }} />
          <kbd aria-hidden="true">/</kbd>
        </label>
        {open && view && (
          <div className="search-panel">
            <SearchHints id="search-hints" findings={view.findings} query={query} onPick={(l) => { onQuery(l); searchRef.current?.blur(); }} />
          </div>
        )}
      </div>
      {view && (
        <button type="button" className="icon-btn control" onClick={onPrint} title="Print a one-page summary">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M7 9V3h10v6 M7 17H5a2 2 0 0 1-2-2v-4a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2h-2 M7 14h10v7H7z" />
          </svg>
          <span className="icon-btn-label">Print summary</span>
        </button>
      )}
      <ThemeButton theme={theme} onTheme={onTheme} />
    </header>
  );
}

/** Switches between the dark theme and the light one, which reads better on a projector. */
export function ThemeButton({ theme, onTheme }: { theme: ThemeName; onTheme: () => void }) {
  return (
    <button type="button" className="icon-btn control" onClick={onTheme} aria-pressed={theme === 'light'}
      title={theme === 'light' ? 'Switch to the dark theme' : 'Switch to the light theme, for presenting'}>
      {theme === 'light' ? (
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" aria-hidden="true">
          <circle cx="12" cy="12" r="4" /><path d="M12 2v2 M12 20v2 M4.9 4.9l1.4 1.4 M17.7 17.7l1.4 1.4 M2 12h2 M20 12h2 M4.9 19.1l1.4-1.4 M17.7 6.3l1.4-1.4" />
        </svg>
      ) : (
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z" />
        </svg>
      )}
      <span className="sr-only">Light theme</span>
    </button>
  );
}
