import { useEffect, useId, useRef, useState } from 'react';
import { mergeBus, prefersReducedMotion } from '../merge';

const HOLD_MS = 1500;
const RELEASE_MS = 380;
const OPEN_DELAY_MS = 850;

/** Findings whose pull request was opened from this tab, so the button stays done after a re-render. */
const opened = new Set<string>();

type Phase = 'idle' | 'holding' | 'opening' | 'done';

/**
 * Press and hold to merge. autosp never merges: a full hold opens the pull request on GitHub, where the
 * person merges it. The hold is the deliberate act; the burst across the dashboard marks it.
 */
export function HoldToMerge({ findingId, pr }: { findingId: string; pr: { url: string; number: number } }) {
  const [phase, setPhase] = useState<Phase>(opened.has(findingId) ? 'done' : 'idle');
  const [blocked, setBlocked] = useState(false);
  const [hint, setHint] = useState(false);
  const btn = useRef<HTMLButtonElement>(null);
  const star = useRef<HTMLSpanElement>(null);
  const charge = useRef(0);
  const holding = useRef(false);
  const pressedAt = useRef(0);
  const frame = useRef(0);
  const last = useRef(0);
  const timers = useRef<number[]>([]);
  const helpId = useId();

  const origin = () => {
    const r = (star.current ?? btn.current)?.getBoundingClientRect();
    return r ? { x: r.left + r.width / 2, y: r.top + r.height / 2 } : { x: innerWidth / 2, y: innerHeight / 2 };
  };

  const apply = (c: number) => {
    charge.current = c;
    btn.current?.style.setProperty('--c', c.toFixed(3));
    mergeBus.setCharge(c, origin());
  };

  const open = () => {
    const w = window.open(pr.url, '_blank');
    if (w) w.opener = null;
    else setBlocked(true);
    setPhase('done');
  };

  const complete = () => {
    holding.current = false;
    opened.add(findingId);
    setPhase('opening');
    btn.current?.style.setProperty('--c', '1');
    mergeBus.burst(origin());
    navigator.vibrate?.(14);
    timers.current.push(window.setTimeout(open, prefersReducedMotion() ? 0 : OPEN_DELAY_MS));
  };

  const tick = (t: number) => {
    const dt = Math.min(64, t - last.current);
    last.current = t;
    const c = Math.max(0, Math.min(1, charge.current + (holding.current ? dt / HOLD_MS : -dt / RELEASE_MS)));
    if (c >= 1) { apply(1); complete(); return; }
    apply(c);
    if (holding.current || c > 0) frame.current = requestAnimationFrame(tick);
  };

  const press = () => {
    if (phase === 'done' || phase === 'opening' || holding.current) return;
    holding.current = true;
    pressedAt.current = performance.now();
    setPhase('holding');
    setHint(false);
    cancelAnimationFrame(frame.current);
    last.current = performance.now();
    frame.current = requestAnimationFrame(tick);
  };

  const release = () => {
    if (!holding.current) return;
    holding.current = false;
    if (performance.now() - pressedAt.current < 280) {
      setHint(true);
      timers.current.push(window.setTimeout(() => setHint(false), 2200));
    }
    setPhase('idle');
  };

  useEffect(() => () => {
    cancelAnimationFrame(frame.current);
    timers.current.forEach(clearTimeout);
    if (charge.current > 0 && charge.current < 1) mergeBus.setCharge(0, mergeBus.origin);
  }, []);

  const label = phase === 'done'
    ? blocked ? `Pull request #${pr.number} is ready on GitHub` : `Opened #${pr.number} on GitHub`
    : phase === 'opening' ? `Opening #${pr.number} on GitHub`
    : phase === 'holding' ? 'Keep holding' : `Hold to merge #${pr.number}`;
  const sub = phase === 'done' || phase === 'opening'
    ? 'Merge it there. The dashboard updates once GitHub records your approval.'
    : hint ? 'Press and hold until the bar fills.' : 'Opens the pull request on GitHub, where you merge it.';

  return (
    <div className="hold-wrap">
      <button
        ref={btn}
        type="button"
        className={`hold is-${phase}`}
        aria-describedby={helpId}
        aria-disabled={phase === 'done' || phase === 'opening'}
        onPointerDown={(e) => { if (e.button === 0) { e.currentTarget.setPointerCapture(e.pointerId); press(); } }}
        onPointerUp={release}
        onPointerCancel={release}
        onLostPointerCapture={release}
        onKeyDown={(e) => { if ((e.key === ' ' || e.key === 'Enter') && !e.repeat) { e.preventDefault(); press(); } }}
        onKeyUp={(e) => { if (e.key === ' ' || e.key === 'Enter') { e.preventDefault(); release(); } }}
        onBlur={release}
        onContextMenu={(e) => e.preventDefault()}
      >
        <span className="hold-fill" aria-hidden="true" />
        <span className="hold-socket" ref={star} aria-hidden="true"><ChromeStar /></span>
        <span className="hold-label">{label}</span>
        <span className="hold-ticks" aria-hidden="true">
          {Array.from({ length: 10 }, (_, i) => <i key={i} style={{ ['--i' as string]: i }} />)}
        </span>
      </button>
      <span id={helpId} className="muted small center hold-sub" aria-live="polite">{sub}</span>
      {phase === 'done' && (
        <a className="muted small center hold-again" href={pr.url} target="_blank" rel="noreferrer noopener">
          {blocked ? 'Your browser blocked the new tab. Open the pull request' : 'Open the pull request again'}
        </a>
      )}
    </div>
  );
}

/** The four-point chrome star with its orbit, after the reference artwork. Drawn in a -1..1 box. */
export function ChromeStar() {
  const id = useId().replace(/:/g, '');
  return (
    <svg viewBox="-1.2 -1.2 2.4 2.4" className="chrome-star">
      <defs>
        <linearGradient id={`${id}s`} x1="-0.8" y1="-1" x2="0.8" y2="1" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#ffffff" />
          <stop offset="0.32" stopColor="#d9ceff" />
          <stop offset="0.55" stopColor="#7a5cf0" />
          <stop offset="0.72" stopColor="#efe9ff" />
          <stop offset="1" stopColor="#5a3fd0" />
        </linearGradient>
        <linearGradient id={`${id}o`} x1="-1" y1="0" x2="1" y2="0" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#b9a6ff" stopOpacity="0.15" />
          <stop offset="0.6" stopColor="#e6deff" />
          <stop offset="1" stopColor="#8b6cff" stopOpacity="0.4" />
        </linearGradient>
      </defs>
      <g className="chrome-orbit">
        <ellipse rx="1.05" ry="0.34" fill="none" stroke={`url(#${id}o)`} strokeWidth="0.07" />
      </g>
      <path className="chrome-body" fill={`url(#${id}s)`}
        d="M0 -1.05 C0.07 -0.22 0.22 -0.07 1.05 0 C0.22 0.07 0.07 0.22 0 1.05 C-0.07 0.22 -0.22 0.07 -1.05 0 C-0.22 -0.07 -0.07 -0.22 0 -1.05 Z" />
      <path className="chrome-glint" fill="#fff" d="M0 -0.62 C0.03 -0.1 0.1 -0.03 0.3 0 C0.1 0.03 0.03 0.1 0 0.3 C-0.02 0.08 -0.06 0.02 -0.12 0 C-0.05 -0.03 -0.02 -0.1 0 -0.62 Z" opacity="0.55" />
    </svg>
  );
}
