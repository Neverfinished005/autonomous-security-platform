import { useEffect, useRef, useState } from 'react';
import type { View } from './ui';
import { ChromeStar } from './HoldToMerge';

interface Props {
  view: View;
  onView: (v: View) => void;
  needsYou: number;
  project: string | null;
  limitations: string[];
}

const ITEMS: { view: View; label: string; d: string }[] = [
  { view: 'overview', label: 'Overview', d: 'M12 3v3 M12 18v3 M3 12h3 M18 12h3 M5.6 5.6l2.1 2.1 M16.3 16.3l2.1 2.1 M18.4 5.6l-2.1 2.1 M7.7 16.3l-2.1 2.1 M9 12a3 3 0 1 0 6 0a3 3 0 1 0 -6 0' },
  { view: 'proof', label: 'Proof', d: 'M4 12a2 2 0 1 0 4 0a2 2 0 1 0 -4 0 M16 6a2 2 0 1 0 4 0a2 2 0 1 0 -4 0 M16 18a2 2 0 1 0 4 0a2 2 0 1 0 -4 0 M8 12h3l5-5.2 M11 12l5 5.2' },
  { view: 'audit', label: 'Audit log', d: 'M5 6.5h14 M5 12h14 M5 17.5h9' }
];
const INFO = 'M12 8v.01 M11 12h1v4h1 M3 12a9 9 0 1 0 18 0a9 9 0 1 0 -18 0';
const PIN_KEY = 'autosp.sidebar.pinned';
const OPEN_DELAY = 140, CLOSE_DELAY = 240;

function readPinned(): boolean {
  try { return localStorage.getItem(PIN_KEY) === '1'; } catch { return false; }
}

function Icon({ d }: { d: string }) {
  return (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.7} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={d} />
    </svg>
  );
}

/**
 * The sidebar: a narrow glass rail that opens into a labelled menu on hover or keyboard focus (or stays
 * open when pinned). One indicator slides between views; labels follow the width with a short stagger.
 */
export function Sidebar({ view, onView, needsYou, project, limitations }: Props) {
  const [peek, setPeek] = useState(false);
  const [pinned, setPinned] = useState(readPinned);
  const [about, setAbout] = useState(false);
  const timer = useRef(0);
  const nav = useRef<HTMLElement>(null);
  const open = peek || pinned || about;
  const index = Math.max(0, ITEMS.findIndex((i) => i.view === view));

  const hold = (next: boolean, delay: number) => {
    clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setPeek(next), delay);
  };
  useEffect(() => () => clearTimeout(timer.current), []);
  useEffect(() => {
    try { localStorage.setItem(PIN_KEY, pinned ? '1' : '0'); } catch { /* storage unavailable: pin lasts this visit */ }
  }, [pinned]);
  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      setAbout(false); setPeek(false);
      if (nav.current?.contains(document.activeElement)) (document.activeElement as HTMLElement).blur();
    };
    addEventListener('keydown', onKey);
    return () => removeEventListener('keydown', onKey);
  }, [open]);

  const onMove = (e: React.PointerEvent<HTMLElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    e.currentTarget.style.setProperty('--sx', `${e.clientX - r.left}px`);
    e.currentTarget.style.setProperty('--sy', `${e.clientY - r.top}px`);
  };

  return (
    <nav ref={nav} className={`sidebar glass${open ? ' is-open' : ''}${pinned ? ' is-pinned' : ''}`} aria-label="Views"
      onPointerEnter={() => hold(true, OPEN_DELAY)} onPointerLeave={() => hold(false, CLOSE_DELAY)} onPointerMove={onMove}
      onFocus={() => hold(true, 0)}
      onBlur={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) hold(false, 0); }}>
      <span className="side-light" aria-hidden="true" />

      <div className="side-top">
        <button type="button" className="side-brand tap" onClick={() => setPinned((p) => !p)}
          aria-pressed={pinned} aria-label={pinned ? 'Unpin the sidebar' : 'Keep the sidebar open'}>
          <span className="side-mark" aria-hidden="true"><ChromeStar /></span>
          <span className="side-words" style={{ ['--i' as string]: 0 }}>
            <span className="side-wordmark">autosp</span>
            <span className="side-byline">by Nexarise</span>
          </span>
        </button>
        <span className="side-pin" aria-hidden="true" style={{ ['--i' as string]: 0 }}>
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.7} strokeLinecap="round" strokeLinejoin="round">
            {pinned ? <path d="M15 6l-6 6l6 6" /> : <path d="M9 6l6 6l-6 6" />}
          </svg>
        </span>
      </div>

      <span className="side-rule" aria-hidden="true" />
      <span className="side-heading" style={{ ['--i' as string]: 1 }}>Views</span>

      <div className="side-list" style={{ ['--at' as string]: index }}>
        <span className="side-active" aria-hidden="true" />
        <span className="side-tick" aria-hidden="true" />
        <ul>
        {ITEMS.map((item, i) => {
          const on = item.view === view;
          const badge = item.view === 'overview' && needsYou > 0 ? needsYou : 0;
          return (
            <li key={item.view}>
              <button type="button" className={`side-item tap${on ? ' is-on' : ''}`} aria-current={on ? 'page' : undefined}
                aria-label={badge ? `${item.label}, ${badge} need you` : item.label} onClick={() => onView(item.view)}>
                <span className="side-icon"><Icon d={item.d} />{badge > 0 && <span className="side-dot" aria-hidden="true" />}</span>
                <span className="side-label" style={{ ['--i' as string]: i + 2 }}>{item.label}</span>
                {badge > 0 && <span className="side-count" style={{ ['--i' as string]: i + 2 }}>{badge}</span>}
                {on && !badge && (
                  <svg className="side-chev" style={{ ['--i' as string]: i + 2 }} width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M9 6l6 6l-6 6" /></svg>
                )}
              </button>
            </li>
          );
        })}
        </ul>
      </div>

      <span className="side-rule" aria-hidden="true" />
      {limitations.length > 0 && (
        <div className="side-about">
          <button type="button" className={`side-item tap${about ? ' is-lit' : ''}`} aria-expanded={about} onClick={() => setAbout((a) => !a)}>
            <span className="side-icon"><Icon d={INFO} /></span>
            <span className="side-label" style={{ ['--i' as string]: 5 }}>What this covers</span>
          </button>
          <div className={`side-note${about ? ' is-open' : ''}`} aria-hidden={!about}>
            <div>{limitations.map((l) => <p key={l} className="small">{l}</p>)}</div>
          </div>
        </div>
      )}

      <span className="grow" />
      {project && (
        <div className="side-foot">
          <span className="side-avatar" aria-hidden="true">{project.slice(0, 1).toUpperCase()}</span>
          <span className="side-words" style={{ ['--i' as string]: 6 }}>
            <span className="side-project">{project}</span>
            <span className="side-byline">Read-only</span>
          </span>
        </div>
      )}
    </nav>
  );
}
