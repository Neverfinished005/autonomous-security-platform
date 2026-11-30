import { useEffect, useId, useRef, useState } from 'react';
import { mergeBus, prefersReducedMotion } from '../merge';

const HOLD_MS = 1600;       // slow and linear where the person is deciding
const RELEASE_TAU = 70;     // fast exponential ease-out (~200 ms to settle) where the system answers
const SPRING = 16;          // critically damped follower: the visible charge never jumps
const OPEN_DELAY_MS = 1100; // let the bloom start before the new tab takes focus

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
  const charge = useRef(0);   // the real progress, which decides completion
  const shown = useRef({ v: 0, vel: 0 }); // what is drawn: follows `charge` through a spring
  const holding = useRef(false);
  const pressedAt = useRef(0);
  const frame = useRef(0);
  const last = useRef(0);
  const timers = useRef<number[]>([]);
  const helpId = useId();
  const count = useRef<HTMLSpanElement>(null);

  const origin = () => {
    const r = (star.current ?? btn.current)?.getBoundingClientRect();
    return r ? { x: r.left + r.width / 2, y: r.top + r.height / 2 } : { x: innerWidth / 2, y: innerHeight / 2 };
  };

  const draw = (c: number) => {
    btn.current?.style.setProperty('--c', c.toFixed(4));
    if (count.current) count.current.textContent = `${Math.max(0, ((1 - charge.current) * HOLD_MS) / 1000).toFixed(1)}s`;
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
    shown.current = { v: 1, vel: 0 };
    draw(1);
    mergeBus.burst(origin());
    navigator.vibrate?.(14);
    timers.current.push(window.setTimeout(open, prefersReducedMotion() ? 0 : OPEN_DELAY_MS));
  };

  const tick = (t: number) => {
    const dt = Math.min(250, t - last.current); // real elapsed time, so a slow device does not stretch the hold
    last.current = t;
    let c = charge.current;
    c = holding.current ? Math.min(1, c + dt / HOLD_MS) : c * Math.exp(-dt / RELEASE_TAU);
    if (c < 0.0005) c = 0;
    charge.current = c;
    // implicit critically damped spring toward the real progress
    const h = dt / 1000, s = shown.current, f = 1 + 2 * h * SPRING, oo = SPRING * SPRING;
    const det = 1 / (f + h * h * oo);
    const v = (f * s.v + h * s.vel + h * h * oo * c) * det;
    s.vel = (s.vel + h * oo * (c - s.v)) * det;
    s.v = Math.max(0, Math.min(1, v));
    if (c >= 1 && s.v > 0.985) { complete(); return; }
    draw(s.v);
    if (holding.current || c > 0 || s.v > 0.001) frame.current = requestAnimationFrame(tick);
    else draw(0);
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
    if (charge.current < 1 && shown.current.v > 0) mergeBus.setCharge(0, mergeBus.origin);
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
        onPointerMove={(e) => {
          const r = e.currentTarget.getBoundingClientRect();
          e.currentTarget.style.setProperty('--mx', `${e.clientX - r.left}px`);
          e.currentTarget.style.setProperty('--my', `${e.clientY - r.top}px`);
        }}
      >
        <span className="hold-spot" aria-hidden="true" />
        <span className="hold-sheen" aria-hidden="true" />
        <span className="hold-fill" aria-hidden="true" />
        <span className="hold-edge" aria-hidden="true" />
        <span className="hold-socket" ref={star} aria-hidden="true">
          <svg className="hold-ring" viewBox="0 0 48 48">
            <circle className="hold-track" cx="24" cy="24" r="22.5" />
            <circle className="hold-arc" cx="24" cy="24" r="22.5" pathLength={100} />
          </svg>
          <span className="hold-emblem"><ChromeStar /></span>
          <svg className="hold-check" viewBox="0 0 24 24"><path d="M6.5 12.5l3.6 3.6 7.4-8.2" pathLength={1} /></svg>
          <span className="hold-sparks">{[0, 1, 2, 3].map((k) => <i key={k} style={{ ['--k' as string]: k }} />)}</span>
        </span>
        <span className="hold-text">
          <span className="hold-label" key={label}>{label}</span>
          {phase === 'holding' && <span className="hold-count" ref={count}>{(HOLD_MS / 1000).toFixed(1)}s</span>}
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
