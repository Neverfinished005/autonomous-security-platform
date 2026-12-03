import { useEffect, useRef, useState, type MouseEvent, type ReactNode } from 'react';
import type { AssessmentView, Finding } from '../api';
import { useViewer } from './SignIn';
import type { ThemeName } from '../theme';
import { statusWords } from '../plain';
import { LogoMark } from './Logo';
import { ThemeButton } from './Header';
import { SelectionPill } from './SelectionPill';
import { StateIcon, type View } from './ui';
import { SearchHints } from './SearchHints';

/*
 * The phone shell. Views move to a tab bar at the bottom, where a thumb reaches them; the top bar keeps
 * only who and what this is. The first limitation is pinned above the tab bar, so it is on screen on every
 * view, as it is on the desktop, and opens to the full list on a tap.
 */

const TABS: { view: View; label: string; d: string }[] = [
  { view: 'overview', label: 'Findings', d: 'M5 6.5h.01 M9 6.5h10 M5 12h.01 M9 12h10 M5 17.5h.01 M9 17.5h10' },
  { view: 'proof', label: 'Proof', d: 'M4 12a2 2 0 1 0 4 0a2 2 0 1 0 -4 0 M16 6a2 2 0 1 0 4 0a2 2 0 1 0 -4 0 M16 18a2 2 0 1 0 4 0a2 2 0 1 0 -4 0 M8 12h3l5-5.2 M11 12l5 5.2' },
  { view: 'audit', label: 'Audit log', d: 'M7 4h10a1 1 0 0 1 1 1v15l-3-2-3 2-3-2-3 2V5a1 1 0 0 1 1-1z M9.5 9h5 M9.5 13h5' },
];

export function TopBar({ project, theme, onTheme, onSearch, searching }: { project: string | null; theme: ThemeName; onTheme: () => void; onSearch?: () => void; searching?: boolean }) {
  const viewer = useViewer();
  return (
    <header className="m-top">
      <span className="m-brand">
        <LogoMark size={22} />
        <span className="m-words">
          <span className="m-wordmark">autosp</span>
          {project && <span className="m-project">{project}</span>}
        </span>
      </span>
      <span className="m-top-actions">
        {onSearch && (
          <button type="button" className="icon-btn control" onClick={onSearch} aria-pressed={!!searching} aria-label="Search findings">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.6} strokeLinecap="round" aria-hidden="true"><circle cx="11" cy="11" r="6.5" /><path d="m20 20-4.2-4.2" /></svg>
          </button>
        )}
        <ThemeButton theme={theme} onTheme={onTheme} />
        {viewer && (
          <button type="button" className="icon-btn control" onClick={viewer.signOut} aria-label={`Sign out ${viewer.login}`}>
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.6} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M10 5H6a1 1 0 0 0-1 1v12a1 1 0 0 0 1 1h4 M15 8l4 4-4 4 M19 12H10" /></svg>
          </button>
        )}
      </span>
    </header>
  );
}

export function TabBar({ view, onView, needsYou }: { view: View; onView: (v: View) => void; needsYou: number }) {
  return (
    <nav className="m-tabs" aria-label="Views">
      <div className="m-tab-row">
        {TABS.map((t) => (
          <button key={t.view} type="button" className={`m-tab tap${view === t.view ? ' is-on' : ''}`}
            aria-current={view === t.view ? 'page' : undefined} onClick={(e) => { dropPointerFocus(e); onView(t.view); }}>
            <span className="m-tab-icon">
              <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.6} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d={t.d} />
              </svg>
              {t.view === 'overview' && needsYou > 0 && <span className="m-badge">{needsYou}<span className="sr-only"> need you</span></span>}
            </span>
            <span className="m-tab-label">{t.label}</span>
          </button>
        ))}
        <SelectionPill items=".m-tab" active=".m-tab.is-on" shape="capsule" />
      </div>
    </nav>
  );
}

export function LimitStrip({ limitations }: { limitations: string[] }) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  // Open, it covers the screen behind it, so a tap anywhere else or Escape closes it.
  useEffect(() => {
    if (!open) return undefined;
    const outside = (e: PointerEvent) => { if (!box.current?.contains(e.target as Node)) setOpen(false); };
    const escape = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false); };
    document.addEventListener('pointerdown', outside);
    document.addEventListener('keydown', escape);
    return () => {
      document.removeEventListener('pointerdown', outside);
      document.removeEventListener('keydown', escape);
    };
  }, [open]);
  const first = limitations[0];
  if (!first) return null;
  return (
    <div ref={box} className={`m-limit${open ? ' is-open' : ''}`}>
      <button type="button" className="m-limit-button" aria-expanded={open} onClick={() => setOpen((o) => !o)}>
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" aria-hidden="true">
          <path d="M12 8v.01 M11 12h1v4h1 M3 12a9 9 0 1 0 18 0a9 9 0 1 0 -18 0" />
        </svg>
        <span className="m-limit-text">{first}</span>
      </button>
      {open && limitations.length > 1 && (
        <ul className="m-limit-more">{limitations.slice(1).map((l) => <li key={l}>{l}</li>)}</ul>
      )}
    </div>
  );
}

/** A tap or click should not leave a keyboard focus ring behind; Enter and Space (detail 0) keep it. */
const dropPointerFocus = (e: MouseEvent<HTMLElement>) => { if (e.detail > 0) e.currentTarget.blur(); };

/** The bar above a finding's detail screen: back to the list, and the neighbours in queue order. */
export function DetailNav({ list, current, onBack, onPick }: { list: Finding[]; current: Finding; onBack: () => void; onPick: (id: string) => void }) {
  const i = list.findIndex((f) => f.id === current.id);
  const prev = i > 0 ? list[i - 1] : undefined;
  const next = i >= 0 && i < list.length - 1 ? list[i + 1] : undefined;
  const arrow = (d: string) => (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={d} /></svg>
  );
  return (
    <div className="m-detail-nav">
      <button type="button" className="m-back tap" onClick={onBack}>
        {arrow('M15 6l-6 6 6 6')}
        All findings
      </button>
      {i >= 0 && (
        <span className="m-step">
          <span className="meta-text tabular">{i + 1} of {list.length}</span>
          <button type="button" className="icon-button tap" aria-label={prev ? `Previous: ${prev.title}` : 'No previous finding'} disabled={!prev} onClick={() => prev && onPick(prev.id)}>{arrow('M15 6l-6 6 6 6')}</button>
          <button type="button" className="icon-button tap" aria-label={next ? `Next: ${next.title}` : 'No next finding'} disabled={!next} onClick={() => next && onPick(next.id)}>{arrow('M9 6l6 6-6 6')}</button>
        </span>
      )}
    </div>
  );
}

/**
 * The phone's first screen. One question answered at the top (what is waiting on me), the findings that
 * need a person as the main content, and everything already settled folded into one row. Counts, the chain
 * check and search are a tap away rather than stacked above the list.
 */
export function PhoneHome({ view, headline, findings, all, query, onQuery, searching, onCloseSearch, onPick, picker }: {
  view: AssessmentView; headline: string; findings: Finding[]; all: Finding[]; query: string; onQuery: (q: string) => void;
  searching: boolean; onCloseSearch: () => void; onPick: (id: string) => void; picker?: ReactNode;
}) {
  const [showDone, setShowDone] = useState(false);
  const field = useRef<HTMLInputElement>(null);
  useEffect(() => { if (searching) field.current?.focus(); }, [searching]);
  const filtering = query.trim() !== '';
  const needs = findings.filter((f) => f.outcome.needs_you);
  const done = findings.filter((f) => !f.outcome.needs_you);
  const chain = view.integrity;

  const row = (f: Finding) => (
    <li key={f.id}>
      <button type="button" className="m-row tap" data-finding={f.id} onClick={(e) => { dropPointerFocus(e); onPick(f.id); }}>
        <StateIcon finding={f} />
        <span className="row-text">
          <span className="row-title">{f.title}</span>
          <span className="row-sub">{statusWords(f)}</span>
        </span>
      </button>
    </li>
  );

  return (
    <section className="m-home" aria-label="Findings">
      {searching ? (
        <div className="m-search-row">
          <label className="search control m-search">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" aria-hidden="true"><circle cx="11" cy="11" r="6.5" /><path d="m20 20-4.2-4.2" /></svg>
            <input ref={field} type="search" aria-label="Search findings" placeholder="Search findings" value={query} onChange={(e) => onQuery(e.target.value)} />
          </label>
          <button type="button" className="m-cancel" onClick={() => { onQuery(''); onCloseSearch(); }}>Cancel</button>
        </div>
      ) : (
        <h1 className="headline m-headline">{headline}</h1>
      )}

      {searching && <SearchHints findings={all} query={query} onPick={(l) => { onQuery(l); field.current?.blur(); }} />}
      {searching && !filtering ? null : (
      <>
      {findings.length === 0 && <p className="empty">Nothing matches “{query.trim()}”. Try one of the suggestions above, or a file name.</p>}

      {needs.length > 0 && (
        <div className="m-group">
          <p className="m-group-head">Needs you <span className="tabular">{needs.length}</span></p>
          <ul className="m-rows">{needs.map(row)}</ul>
        </div>
      )}
      {needs.length === 0 && !filtering && findings.length > 0 && (
        <p className="m-calm">Nothing needs you. Every finding is resolved or with someone.</p>
      )}

      {done.length > 0 && (
        <div className="m-group">
          {filtering || showDone ? (
            <>
              <p className="m-group-head">Done <span className="tabular">{done.length}</span></p>
              <ul className="m-rows">{done.map(row)}</ul>
            </>
          ) : (
            <button type="button" className="m-fold tap" aria-expanded={false} onClick={(e) => { dropPointerFocus(e); setShowDone(true); }}>
              <span>{done.length === 1 ? '1 finding is done' : `${done.length} findings are done`}</span>
              <span className="m-fold-show">Show</span>
            </button>
          )}
        </div>
      )}

      </>
      )}
      {!searching && chain.chain_ok !== undefined && (
        <p className={`m-foot chain ${chain.chain_ok ? 'is-ok' : 'is-bad'}`}>
          <span className="dot" aria-hidden="true" />
          {chain.chain_ok ? `Audit chain verified, ${chain.chain_rows ?? 0} entries` : `Audit chain broken at entry ${chain.broken_at_seq ?? '?'}`}
        </p>
      )}
      {picker}
    </section>
  );
}
