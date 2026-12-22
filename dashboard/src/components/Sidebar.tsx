import { useEffect, useRef, useState } from 'react';
import type { View } from './ui';
import { SelectionPill } from './SelectionPill';
import { LogoMark } from './Logo';
import { useViewer } from './SignIn';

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
/* a new key: the old one was set by clicking the logo, often by accident, and kept the menu open for good */
const PIN_KEY = 'autosp.sidebar.pin.v2';
const OPEN_DELAY = 140, CLOSE_DELAY = 240;

function readPinned(): boolean {
  try { return localStorage.getItem(PIN_KEY) === '1'; } catch { return false; }
}

/**
 * True when focus arrived from the keyboard. A click also focuses the button it lands on, and that focus
 * comes back whenever the window is focused again: opening the menu on it left the menu open with no
 * pointer over it to close it.
 */
function keyboardFocus(t: EventTarget): boolean {
  try { return t instanceof HTMLElement && t.matches(':focus-visible'); } catch { return false; }
}

function Icon({ d }: { d: string }) {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={d} />
    </svg>
  );
}

/**
 * The sidebar: a narrow rail that opens into a labelled menu on hover or keyboard focus (or stays
 * open when pinned). One pill slides between views; labels follow the width with a short stagger.
 */
export function Sidebar({ view, onView, needsYou, project, limitations }: Props) {
  const [peek, setPeek] = useState(false);
  const [pinned, setPinned] = useState(readPinned);
  const [about, setAbout] = useState(false);
  const timer = useRef(0);
  const nav = useRef<HTMLElement>(null);
  const open = peek || pinned || about;
  const viewer = useViewer();

  const hold = (next: boolean, delay: number) => {
    clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setPeek(next), delay);
  };
  useEffect(() => () => clearTimeout(timer.current), []);
  useEffect(() => {
    try { localStorage.setItem(PIN_KEY, pinned ? '1' : '0'); } catch { /* storage unavailable: pin lasts this visit */ }
  }, [pinned]);
  /* "What this covers" stays open while it is being read, and closes on any press outside the sidebar */
  useEffect(() => {
    if (!about) return undefined;
    const onDown = (e: PointerEvent) => { if (!nav.current?.contains(e.target as Node)) { setAbout(false); hold(false, 0); } };
    addEventListener('pointerdown', onDown);
    return () => removeEventListener('pointerdown', onDown);
  }, [about]);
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

  return (
    <nav ref={nav} className={`sidebar${open ? ' is-open' : ''}${pinned ? ' is-pinned' : ''}`} aria-label="Views"
      onPointerEnter={(e) => { if (e.pointerType !== 'touch') hold(true, OPEN_DELAY); }}
      onPointerLeave={(e) => { if (e.pointerType !== 'touch') { hold(false, CLOSE_DELAY); setAbout(false); } }}
      onFocus={(e) => { if (keyboardFocus(e.target)) hold(true, 0); }}
      onBlur={(e) => { const to = e.relatedTarget as Node | null; if (to && !e.currentTarget.contains(to)) { hold(false, 0); setAbout(false); } }}
      onClick={(e) => { if (e.detail > 0) (document.activeElement as HTMLElement | null)?.blur?.(); }}>
      <div className="side-top">
        <button type="button" className="side-brand tap" onClick={() => onView('overview')} aria-label="autosp, go to the overview">
          <span className="side-mark" aria-hidden="true"><LogoMark size={24} /></span>
          <span className="side-words" style={{ ['--i' as string]: 0 }}>
            <span className="side-wordmark">autosp</span>
            <span className="side-byline">by Nexarise</span>
          </span>
        </button>
        <button type="button" className={`side-pin tap${pinned ? ' is-on' : ''}`} style={{ ['--i' as string]: 0 }}
          onClick={() => setPinned((p) => !p)} aria-pressed={pinned} title={pinned ? 'Unpin: open on hover only' : 'Keep the menu open'}
          aria-label={pinned ? 'Unpin the sidebar' : 'Keep the sidebar open'} tabIndex={open ? 0 : -1}>
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.7} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d={pinned ? 'M9 4h6l-1 6l3 3H7l3-3z M12 16v5' : 'M9 4h6l-1 6l3 3H7l3-3z M12 16v5 M4 4l16 16'} />
          </svg>
        </button>
      </div>

      <span className="side-rule" aria-hidden="true" />
      <span className="side-heading" style={{ ['--i' as string]: 1 }}>Views</span>

      <div className="side-list">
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
        <SelectionPill items=".side-item" active=".side-item.is-on" shape="item" />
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
            {viewer ? (
              <>
                <span className="side-byline side-viewer">{viewer.login}</span>
                <button type="button" className="text-button side-signout" onClick={viewer.signOut}>Sign out</button>
              </>
            ) : <span className="side-byline">Read-only</span>}
          </span>
        </div>
      )}
    </nav>
  );
}
