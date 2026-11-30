import { useEffect, useId, useRef, useState } from 'react';
import { prefersReducedMotion } from '../merge';

const DONE_AT = 0.94;        // how far the handle must travel to count as a merge
const RETURN_MS = 260;       // a released handle eases home
const KEY_HOLD_MS = 1200;    // keyboard: hold Enter or Space this long
const OPEN_DELAY_MS = 420;   // the track finishes lighting before the new tab takes focus
const EASE = (t: number) => 1 - Math.pow(1 - t, 3);

/** Findings whose pull request was opened from this tab, so the control stays done after a re-render. */
const opened = new Set<string>();

type Phase = 'idle' | 'sliding' | 'opening' | 'done';

/**
 * Slide to merge. The track is the patch line: a row of dots that lights up behind the handle.
 * autosp never merges. Sliding all the way opens the pull request on GitHub, where the person merges it.
 * Keyboard: hold Enter or Space until the line is lit.
 */
export function SlideToMerge({ findingId, pr }: { findingId: string; pr: { url: string; number: number } }) {
  const [phase, setPhase] = useState<Phase>(opened.has(findingId) ? 'done' : 'idle');
  const [blocked, setBlocked] = useState(false);
  const track = useRef<HTMLDivElement>(null);
  const handle = useRef<HTMLButtonElement>(null);
  const p = useRef(opened.has(findingId) ? 1 : 0);
  const drag = useRef<{ x0: number; p0: number } | null>(null);
  const anim = useRef(0);
  const timers = useRef<number[]>([]);
  const helpId = useId();

  const range = () => {
    const t = track.current, h = handle.current;
    return t && h ? Math.max(1, t.clientWidth - h.offsetWidth - 8) : 1;
  };
  const draw = (v: number) => {
    p.current = v;
    track.current?.style.setProperty('--p', v.toFixed(4));
    track.current?.style.setProperty('--x', `${(v * range()).toFixed(1)}px`);
  };
  const tween = (to: number, ms: number, then?: () => void) => {
    cancelAnimationFrame(anim.current);
    const from = p.current, t0 = performance.now();
    if (prefersReducedMotion() || ms === 0) { draw(to); then?.(); return; }
    const step = (now: number) => {
      const k = Math.min(1, (now - t0) / ms);
      draw(from + (to - from) * EASE(k));
      if (k < 1) anim.current = requestAnimationFrame(step); else then?.();
    };
    anim.current = requestAnimationFrame(step);
  };

  const complete = () => {
    opened.add(findingId);
    setPhase('opening');
    navigator.vibrate?.(12);
    tween(1, 160, () => {
      timers.current.push(window.setTimeout(() => {
        const w = window.open(pr.url, '_blank');
        if (w) w.opener = null; else setBlocked(true);
        setPhase('done');
      }, prefersReducedMotion() ? 0 : OPEN_DELAY_MS));
    });
  };
  const settle = () => {
    if (p.current >= DONE_AT) complete();
    else { setPhase('idle'); tween(0, RETURN_MS); }
  };

  const locked = phase === 'opening' || phase === 'done';
  const onDown = (e: React.PointerEvent<HTMLButtonElement>) => {
    if (locked || e.button !== 0) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    cancelAnimationFrame(anim.current);
    drag.current = { x0: e.clientX, p0: p.current };
    setPhase('sliding');
  };
  const onMove = (e: React.PointerEvent<HTMLButtonElement>) => {
    const d = drag.current;
    if (!d) return;
    draw(Math.max(0, Math.min(1, d.p0 + (e.clientX - d.x0) / range())));
  };
  const onUp = () => {
    if (!drag.current) return;
    drag.current = null;
    settle();
  };

  // keyboard: holding Enter or Space slides the handle at a steady pace; letting go early returns it
  const keyHeld = useRef(false);
  const onKeyDown = (e: React.KeyboardEvent) => {
    if (locked || (e.key !== 'Enter' && e.key !== ' ')) return;
    e.preventDefault();
    if (e.repeat || keyHeld.current) return;
    keyHeld.current = true;
    setPhase('sliding');
    tween(1, KEY_HOLD_MS * (1 - p.current), () => { if (keyHeld.current) { keyHeld.current = false; complete(); } });
  };
  const onKeyUp = (e: React.KeyboardEvent) => {
    if (e.key !== 'Enter' && e.key !== ' ') return;
    e.preventDefault();
    if (!keyHeld.current) return;
    keyHeld.current = false;
    settle();
  };

  useEffect(() => {
    draw(p.current);
    const ro = new ResizeObserver(() => draw(p.current));
    if (track.current) ro.observe(track.current);
    return () => { ro.disconnect(); cancelAnimationFrame(anim.current); timers.current.forEach(clearTimeout); };
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const label = phase === 'done' ? (blocked ? `Pull request #${pr.number} is ready on GitHub` : `Opened #${pr.number} on GitHub`)
    : phase === 'opening' ? `Opening #${pr.number} on GitHub` : `Slide to merge #${pr.number}`;
  const sub = locked ? 'Merge it there. This page updates once GitHub records your approval'
    : 'Opens the pull request on GitHub, where you merge it. Or hold Enter';

  return (
    <div className="slide-wrap">
      <div ref={track} className={`slide is-${phase}`}>
        <span className="slide-dots" aria-hidden="true" />
        <span className="slide-lit" aria-hidden="true" />
        <span className="slide-label" key={label} aria-hidden="true"><span>{label}</span></span>
        <button ref={handle} type="button" className="slide-handle" aria-describedby={helpId} aria-disabled={locked}
          aria-label={locked ? label : `Merge pull request #${pr.number}: slide right, or hold Enter`}
          onPointerDown={onDown} onPointerMove={onMove} onPointerUp={onUp} onPointerCancel={onUp} onLostPointerCapture={onUp}
          onKeyDown={onKeyDown} onKeyUp={onKeyUp} onBlur={() => { if (keyHeld.current) { keyHeld.current = false; settle(); } }}
          onContextMenu={(e) => e.preventDefault()}>
          <svg className="slide-arrow" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M5 12h14 M13 6l6 6-6 6" /></svg>
          <svg className="slide-check" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M5.5 12.5l4.2 4.2 8.8-9.4" pathLength={1} /></svg>
        </button>
      </div>
      <span id={helpId} className="slide-sub" aria-live="polite">{sub}</span>
      {phase === 'done' && (
        <a className="slide-again" href={pr.url} target="_blank" rel="noreferrer noopener">
          {blocked ? 'Your browser blocked the new tab. Open the pull request' : 'Open the pull request again'}
        </a>
      )}
    </div>
  );
}
