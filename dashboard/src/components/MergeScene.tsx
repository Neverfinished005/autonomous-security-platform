import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';

/*
 * The merge moment, in two honest states.
 *   ready:  the fix branch runs up to main and stops at an open ring. A person still merges, on GitHub. Nothing
 *           leaves this page until they press the link, and the scene waits for them.
 *   merged: the branch lands on main, the node fills, a check is drawn. Only for a recorded merge.
 */
export type MergeKind = 'ready' | 'merged';

const MERGED_MS = 4200;       // a recorded merge closes by itself; the ready scene waits
const LEAVE_MS = 320;

const BRANCH = 'M 70 190 C 190 190 220 190 260 150 C 295 115 305 80 360 80';
const BRANCH_OPEN = 'M 70 190 C 190 190 220 190 260 150 C 281 129 293 108 311 95';

interface Props {
  kind: MergeKind;
  number: number;
  title: string;
  by?: string;
  /** ready only: the pull request. */
  href?: string;
  onClose: () => void;
}

export function MergeScene({ kind, number, title, by, href, onClose }: Props) {
  const [leaving, setLeaving] = useState(false);
  const card = useRef<HTMLDivElement>(null);
  const primary = useRef<HTMLAnchorElement & HTMLButtonElement>(null);
  const done = useRef(onClose);
  done.current = onClose;

  useEffect(() => {
    const before = document.activeElement as HTMLElement | null;
    primary.current?.focus({ preventScroll: true });
    const timer = kind === 'merged' ? window.setTimeout(() => setLeaving(true), MERGED_MS) : 0;
    return () => { clearTimeout(timer); before?.focus({ preventScroll: true }); };
  }, [kind]);

  useEffect(() => {
    if (!leaving) return undefined;
    const timer = window.setTimeout(() => done.current(), LEAVE_MS);
    return () => clearTimeout(timer);
  }, [leaving]);

  // the scene is modal: keys stop here, so the list behind does not move
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      e.stopPropagation();
      // Enter still held from the button must not press whatever has just taken focus
      if (e.repeat) { e.preventDefault(); return; }
      if (e.key === 'Escape') { e.preventDefault(); setLeaving(true); return; }
      if (e.key !== 'Tab') return;
      const stops = Array.from(card.current?.querySelectorAll<HTMLElement>('a, button') ?? []);
      if (!stops.length) return;
      e.preventDefault();
      const at = stops.indexOf(document.activeElement as HTMLElement);
      stops[(at + (e.shiftKey ? stops.length - 1 : 1)) % stops.length]!.focus();
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, []);

  const merged = kind === 'merged';
  const path = merged ? BRANCH : BRANCH_OPEN;

  return createPortal(
    <div className={`merge-scene is-${kind}${leaving ? ' is-leaving' : ''}`} role="dialog" aria-modal="true"
      aria-labelledby="merge-title" onClick={(e) => { if (e.target === e.currentTarget) setLeaving(true); }}>
      <div className="merge-card" ref={card}>
        <svg className="merge-art" viewBox="0 0 520 240" aria-hidden="true">
          <path className="ms-main" d="M 40 80 H 480" pathLength={1} />
          <path className="ms-branch" d={path} pathLength={1} />
          <circle className="ms-dot ms-d1" cx={90} cy={80} r={5} />
          <circle className="ms-dot ms-d2" cx={200} cy={80} r={5} />
          <circle className="ms-dot ms-d3" cx={70} cy={190} r={5} />
          <circle className="ms-dot ms-d4" cx={180} cy={188} r={5} />
          <g transform="translate(360 80)">
            <circle className="ms-node" r={20} />
            {merged && <path className="ms-check" d="M -8 0.5 L -2.5 6 L 9 -6" pathLength={1} />}
          </g>
          {!merged && <circle className="ms-wait" cx={311} cy={95} r={8} />}
          <text className="ms-label" x={480} y={60} textAnchor="end">main</text>
          <text className="ms-label" x={70} y={218}>fix · PR #{number}</text>
        </svg>
        <h2 id="merge-title" className="merge-title">{merged ? `PR #${number} merged` : `PR #${number} is ready to merge`}</h2>
        <p className="merge-sub">
          {merged ? `${title}. Fixed, approved by ${by ?? 'a person'}.` : 'Nothing is merged yet. Review the fix and merge it on GitHub.'}
        </p>
        <div className="merge-actions">
          {merged ? (
            <button ref={primary} type="button" className="merge-close" onClick={() => setLeaving(true)}>Continue</button>
          ) : (
            <>
              <a ref={primary} className="merge-close is-primary" href={href} target="_blank" rel="noreferrer noopener"
                onClick={() => setLeaving(true)}>Open PR #{number} on GitHub</a>
              <button type="button" className="merge-close" onClick={() => setLeaving(true)}>Not now</button>
            </>
          )}
        </div>
      </div>
    </div>,
    document.body,
  );
}
