import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import type { Finding, Gate } from '../api';
import { prefersReducedMotion } from '../merge';
import { GATE_TONE, RESULT, TONE, toneOf, variantItems } from '../theme';
import { ToneIcon } from './ui';

/*
 * The proof as a living tree: finding → gates → what the focused gate recorded.
 *
 * Motion follows the research behind it:
 *  - object constancy: every leaf and edge is born from its gate and returns to it (d3 collapsible tree);
 *  - staged transitions: switching gates first folds the old evidence and glides the column, then grows
 *    the new evidence (Heer & Robertson 2007);
 *  - a spring camera keeps the focused gate centred (smooth, interruptible; after van Wijk & Nuij);
 *  - bundled edges leave a gate together and fan out late (Holten 2006);
 *  - a variant replay is one short, staged event whose ending says what the record says (Tversky's
 *    congruence and apprehension principles);
 *  - hover isolates a path and shows details on demand (Shneiderman; Honeycomb/Dynatrace maps).
 * Positions are written straight to the DOM each frame, so React never re-renders mid-animation.
 */

interface Props {
  finding: Finding;
  focus: string;
  onFocus: (gate: string) => void;
  selected: number;
  onSelect: (i: number) => void;
}

interface Leaf { text: string; on: boolean; pick?: () => void }
type Hover = { kind: 'gate'; i: number } | { kind: 'leaf'; i: number } | null;
type Mark = { kind: 'absorb' | 'hit' | 'fire'; id: number; i?: number } | null;

const ORB = { x: 17, y: 50 };
const GATE_X = 31;
const SPACING = 17;           // % between gates in the column
const TRAIL = 8;
const ENTER_MS = 560, ENTER_STAGGER = 20, EXIT_MS = 240, GATE_IN_MS = 620, GATE_STAGGER = 90;
const STEP_MS = 1250;         // replay-all pace: slow enough to follow one attack at a time

const clamp01 = (v: number) => (v < 0 ? 0 : v > 1 ? 1 : v);
const outCubic = (t: number) => 1 - Math.pow(1 - t, 3);
const inCubic = (t: number) => t * t * t;
const inOut = (t: number) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);
const lerp = (a: number, b: number, t: number) => a + (b - a) * t;

function gateTone(g: Gate | undefined): string { return GATE_TONE[g?.status ?? ''] ?? TONE.idle; }
function gateGlyph(g: Gate): 'ok' | 'bad' | 'wait' | 'idle' {
  return g.status === 'pass' ? 'ok' : g.status === 'fail' ? 'bad' : g.status === 'inconclusive' ? 'wait' : 'idle';
}

function leavesFor(f: Finding, focus: string, selected: number, onSelect: (i: number) => void): Leaf[] {
  if (focus === 'gate2') {
    const { n, texts } = variantItems(f);
    return Array.from({ length: n }, (_, i) => ({ text: texts[i] ?? `Variant ${i + 1}`, on: i === selected, pick: () => onSelect(i) }));
  }
  const gate = f.gates.find((g) => g.key === focus);
  return (gate?.details ?? []).map((d) => ({ text: d, on: false }));
}

/** Leaf targets, centred on the focused gate (always settled at y = 50). */
function leafLayout(n: number) {
  const gap = Math.min(88 / Math.max(1, n), 11);
  return (i: number) => ({
    x: 60 + 8 * Math.sin((Math.PI * (i + 0.5)) / Math.max(1, n)),
    y: 50 + (i - (n - 1) / 2) * gap
  });
}

const curve = (ax: number, ay: number, bx: number, by: number, bundle = 0.5) => {
  const mx = ax + (bx - ax) * bundle;
  return `M${ax} ${ay} C ${mx} ${ay}, ${ax + (bx - ax) * (1 - bundle * 0.9)} ${by}, ${bx} ${by}`;
};

export function ProofTree({ finding, focus, onFocus, selected, onSelect }: Props) {
  const gates = finding.gates;
  const c = toneOf(finding);
  const look = RESULT[finding.variants.result];
  const focusIndex = Math.max(0, gates.findIndex((g) => g.key === focus));

  const [shown, setShown] = useState(focus);                 // the gate whose evidence is on screen
  const shownIndex = Math.max(0, gates.findIndex((g) => g.key === shown));
  const leaves = leavesFor(finding, shown, selected, onSelect);
  const n = leaves.length;
  const isVariants = shown === 'gate2';

  const [hover, setHover] = useState<Hover>(null);
  const [card, setCard] = useState<Hover>(null);
  const [mark, setMark] = useState<Mark>(null);
  const [playing, setPlaying] = useState<number | null>(null);

  const stage = useRef<HTMLElement>(null);
  const gatePaths = useRef<(SVGPathElement | null)[]>([]);
  const gateBtns = useRef<(HTMLButtonElement | null)[]>([]);
  const leafPaths = useRef<(SVGPathElement | null)[]>([]);
  const leafBtns = useRef<(HTMLButtonElement | null)[]>([]);
  const dots = useRef<(HTMLSpanElement | null)[]>([]);
  const hoverTimer = useRef(0);
  const playTimer = useRef(0);
  const seq = useRef(0);
  const still = useRef(prefersReducedMotion());

  // the latest render's values, read by the frame loop (which outlives any one render)
  const live = useRef({ count: 0, shownIndex: 0, gateCount: 0 });
  live.current = { count: n, shownIndex, gateCount: gates.length };

  // animation state, mutated by the frame loop only
  const A = useRef({
    raf: 0, anchorX: 49,
    col: focusIndex, colV: 0, colTarget: focusIndex,
    gateT0: performance.now(), gateDone: false,
    mode: 'enter' as 'enter' | 'exit' | 'idle', modeT0: performance.now() + 380, exitFrom: [] as number[], e: [] as number[],
    pendingFocus: null as string | null,
    pulse: null as null | { t0: number; ms: number; segs: { el: SVGPathElement; reverse: boolean }[]; end: 'absorb' | 'hit' | 'fade'; tone: string; id: number; fired: boolean }
  });

  const measure = () => {
    const s = stage.current, g = gateBtns.current[0];
    if (s && g && s.clientWidth) A.current.anchorX = ((g.offsetLeft + g.offsetWidth) / s.clientWidth) * 100;
  };

  const frame = (now: number) => {
    const a = A.current;
    let busy = false;

    // spring camera on the gate column (critically damped, interruptible)
    const dt = 1 / 60, w = 11;
    const f = 1 + 2 * dt * w, oo = w * w, det = 1 / (f + dt * dt * oo);
    const col = (f * a.col + dt * a.colV + dt * dt * oo * a.colTarget) * det;
    a.colV = (a.colV + dt * oo * (a.colTarget - a.col)) * det;
    a.col = col;
    if (Math.abs(a.col - a.colTarget) > 0.001 || Math.abs(a.colV) > 0.001) busy = true; else { a.col = a.colTarget; a.colV = 0; }

    // gates grow out of the finding on entry
    const L = live.current;
    for (let i = 0; i < L.gateCount; i++) {
      const g = still.current ? 1 : outCubic(clamp01((now - a.gateT0 - i * GATE_STAGGER) / GATE_IN_MS));
      if (g < 1) busy = true;
      const y = 50 + (i - a.col) * SPACING;
      const px = lerp(ORB.x, GATE_X, g), py = lerp(ORB.y, y, g);
      gatePaths.current[i]?.setAttribute('d', curve(ORB.x, ORB.y, px, py, 0.5));
      const b = gateBtns.current[i];
      if (b) {
        const dist = Math.min(1, Math.abs(i - a.col));
        b.style.top = `${y}%`;
        b.style.opacity = String(g * (1 - 0.38 * dist));
        b.style.setProperty('--g', String(g));
      }
    }

    // leaves: fold into the gate, or grow out of it
    const ay = 50 + (L.shownIndex - a.col) * SPACING;
    const count = L.count;
    const at = leafLayout(count);
    for (let i = 0; i < count; i++) {
      let e: number;
      if (still.current) e = a.mode === 'exit' ? 0 : 1;
      else if (a.mode === 'enter') e = outCubic(clamp01((now - a.modeT0 - i * ENTER_STAGGER) / ENTER_MS));
      else if (a.mode === 'exit') e = (a.exitFrom[i] ?? 1) * (1 - inCubic(clamp01((now - a.modeT0) / EXIT_MS)));
      else e = 1;
      a.e[i] = e;
      const t = at(i);
      const px = lerp(a.anchorX, t.x, e), py = lerp(ay, t.y, e);
      leafPaths.current[i]?.setAttribute('d', curve(a.anchorX, ay, px - 0.6 * e, py, 0.58));
      const b = leafBtns.current[i];
      if (b) {
        b.style.left = `${px}%`;
        b.style.top = `${py}%`;
        b.style.setProperty('--e', e.toFixed(3));
      }
    }
    if (a.mode === 'enter' && !still.current && now - a.modeT0 < ENTER_MS + count * ENTER_STAGGER) busy = true;
    if (a.mode === 'enter' && (still.current || now - a.modeT0 >= ENTER_MS + count * ENTER_STAGGER)) a.mode = 'idle';
    if (a.mode === 'exit') {
      if (still.current || now - a.modeT0 >= EXIT_MS) {
        const next = a.pendingFocus;
        a.pendingFocus = null;
        a.mode = 'idle';
        if (next) setShown(next);
      } else busy = true;
    }

    // a replay pulse with a short comet tail
    const p = a.pulse;
    if (p) {
      const raw = (now - p.t0) / p.ms;
      const lens = p.segs.map((s) => s.el.getTotalLength());
      const total = lens.reduce((x, y) => x + y, 0) || 1;
      const point = (t: number) => {
        let d = clamp01(t) * total;
        for (let k = 0; k < p.segs.length; k++) {
          const s = p.segs[k], len = lens[k] ?? 0;
          if (s && (d <= len || k === p.segs.length - 1)) return s.el.getPointAtLength(s.reverse ? Math.max(0, len - d) : Math.min(len, d));
          d -= len;
        }
        return { x: 0, y: 0 };
      };
      const fadeOut = p.end === 'fade' ? 1 - clamp01((raw - 0.65) / 0.35) : 1;
      dots.current.forEach((el, k) => {
        if (!el) return;
        const q = point(inOut(clamp01(raw)) - k * 0.016);
        el.style.left = `${q.x}%`;
        el.style.top = `${q.y}%`;
        el.style.background = k === 0 ? '#fff' : p.tone;
        el.style.opacity = raw < 1 + k * 0.035 && raw > 0 ? String(((TRAIL - k) / TRAIL) * fadeOut) : '0';
      });
      if (raw >= 1 && !p.fired) { p.fired = true; if (p.end !== 'fade') setMark({ kind: p.end, id: p.id, i: L.shownIndex }); }
      if (raw < 1 + TRAIL * 0.035) busy = true;
      else { a.pulse = null; dots.current.forEach((el) => { if (el) el.style.opacity = '0'; }); }
    }

    a.raf = busy ? requestAnimationFrame(frame) : 0;
  };

  const kick = () => { if (!A.current.raf) A.current.raf = requestAnimationFrame(frame); };

  // on mount / finding change: grow the whole tree from the finding
  useLayoutEffect(() => {
    const a = A.current;
    const now = performance.now();
    a.gateT0 = now; a.col = focusIndex; a.colTarget = focusIndex; a.colV = 0;
    a.mode = 'enter'; a.modeT0 = now + 360; a.e = [];
    setShown(focus);
    measure();
    frame(now);
    kick();
    const ro = new ResizeObserver(() => { measure(); kick(); frame(performance.now()); });
    if (stage.current) ro.observe(stage.current);
    return () => { ro.disconnect(); cancelAnimationFrame(a.raf); a.raf = 0; };
  }, [finding.id]); // eslint-disable-line react-hooks/exhaustive-deps

  // gate change: stage 1 folds the old evidence and moves the camera; stage 2 (below) grows the new
  useEffect(() => {
    const a = A.current;
    a.colTarget = focusIndex;
    if (focus !== shown) {
      a.pendingFocus = focus;
      if (a.mode !== 'exit') { a.exitFrom = a.e.slice(); a.mode = 'exit'; a.modeT0 = performance.now(); }
      setCard(null); setHover(null); setMark(null); stopPlay();
    }
    kick();
  }, [focus]); // eslint-disable-line react-hooks/exhaustive-deps

  const firstShown = useRef(true);
  useLayoutEffect(() => {
    if (firstShown.current) { firstShown.current = false; return; }
    const a = A.current;
    a.mode = 'enter'; a.modeT0 = performance.now() + 40; a.e = [];
    frame(performance.now());
    kick();
  }, [shown]); // eslint-disable-line react-hooks/exhaustive-deps

  // replay the attack whenever the committed variant changes
  const prevSel = useRef(selected);
  useEffect(() => {
    const was = prevSel.current;
    prevSel.current = selected;
    if (!isVariants || was === selected || focus !== shown) return;
    const leaf = leafPaths.current[selected], gate = gatePaths.current[shownIndex];
    if (!leaf || !gate) return;
    const id = ++seq.current;
    setMark({ kind: 'fire', id, i: selected });
    if (still.current) { if (finding.variants.result === 'held') setMark({ kind: 'absorb', id }); if (finding.variants.result === 'breached') setMark({ kind: 'hit', id }); return; }
    const r = finding.variants.result;
    const segs = r === 'breached' ? [{ el: leaf, reverse: true }, { el: gate, reverse: true }] : [{ el: leaf, reverse: true }];
    A.current.pulse = { t0: performance.now() + 140, ms: r === 'breached' ? 1250 : 780, segs, end: r === 'held' ? 'absorb' : r === 'breached' ? 'hit' : 'fade', tone: look.body, id, fired: false };
    kick();
  }, [selected]); // eslint-disable-line react-hooks/exhaustive-deps

  // replay all: one attack at a time, in corpus order
  const stopPlay = () => { clearTimeout(playTimer.current); setPlaying(null); };
  const play = (from: number) => {
    clearTimeout(playTimer.current);
    setPlaying(from);
    onSelect(from);
    playTimer.current = window.setTimeout(() => (from + 1 < n ? play(from + 1) : setPlaying(null)), STEP_MS);
  };
  useEffect(() => () => { clearTimeout(playTimer.current); clearTimeout(hoverTimer.current); }, []);

  const enter = (h: NonNullable<Hover>) => {
    setHover(h);
    clearTimeout(hoverTimer.current);
    hoverTimer.current = window.setTimeout(() => setCard(h), 260);
  };
  const leave = () => { setHover(null); clearTimeout(hoverTimer.current); setCard(null); };

  // a path is "on" for the hovered node: its gate edge, and for a leaf its own edge
  const onPath = (kind: 'gate' | 'leaf', i: number): boolean | null => {
    if (!hover) return null;
    if (hover.kind === 'gate') return kind === 'gate' ? i === hover.i : hover.i === shownIndex;
    return kind === 'gate' ? i === shownIndex : i === hover.i;
  };
  const edgeCls = (kind: 'gate' | 'leaf', i: number, committed: boolean) => {
    const h = onPath(kind, i);
    return `edge${h === null ? (committed ? ' is-path' : '') : h ? ' is-path' : ' is-dim'}`;
  };

  const pickLeaf = (i: number, fromUser = true) => {
    if (fromUser) stopPlay();
    leaves[i]?.pick?.();
  };
  const leafKey = (e: React.KeyboardEvent, i: number) => {
    const move = (j: number) => { const k = (j + n) % n; pickLeaf(k); leafBtns.current[k]?.focus(); };
    if (e.key === 'ArrowDown') { e.preventDefault(); move(i + 1); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); move(i - 1); }
    else if (e.key === 'ArrowLeft' || e.key === 'Escape') { e.preventDefault(); gateBtns.current[shownIndex]?.focus(); }
  };
  const gateKey = (e: React.KeyboardEvent, i: number) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      const j = Math.max(0, Math.min(gates.length - 1, i + (e.key === 'ArrowDown' ? 1 : -1)));
      const g = gates[j];
      if (g) { onFocus(g.key); gateBtns.current[j]?.focus(); }
    } else if (e.key === 'ArrowRight') {
      e.preventDefault();
      leafBtns.current[isVariants ? selected : 0]?.focus();
    }
  };

  const at = leafLayout(n);
  const focusedGate = gates[shownIndex];
  const cardLeaf = card?.kind === 'leaf' ? leaves[card.i] : undefined;
  const cardGate = card?.kind === 'gate' ? gates[card.i] : undefined;

  return (
    <section ref={stage} className={`stage proof graph${hover ? ' is-skim' : ''}`} aria-label="Proof" key={finding.id}>
      <div className="stage-title">
        <p className="muted small">Proof · {finding.class_name}</p>
        <h1>{finding.title}</h1>
        <nav className="crumbs small" aria-label="Where you are in the proof">
          <span className="mono">{finding.location}</span>
          <span className="crumb-sep" aria-hidden="true" />
          <span key={`g-${shown}`} className="crumb">{focusedGate ? `${focusedGate.name} · ${focusedGate.title}` : 'No gates recorded'}</span>
          {isVariants && n > 0 && (
            <>
              <span className="crumb-sep" aria-hidden="true" />
              <span key={`v-${selected}`} className="crumb">Variant {selected + 1} of {n}</span>
            </>
          )}
        </nav>
      </div>

      <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true" className="links">
        {gates.map((g, i) => (
          <path key={g.key} ref={(el) => { gatePaths.current[i] = el; }} className={edgeCls('gate', i, g.key === focus)}
            vectorEffect="non-scaling-stroke" fill="none"
            stroke={g.key === focus ? gateTone(g) : 'rgba(255,255,255,0.28)'} strokeWidth={g.key === focus ? 1.6 : 1} />
        ))}
        {leaves.map((l, i) => (
          <path key={`${shown}-${i}`} ref={(el) => { leafPaths.current[i] = el; }} className={edgeCls('leaf', i, l.on)}
            vectorEffect="non-scaling-stroke" fill="none"
            stroke={isVariants ? look.body : 'rgba(255,255,255,0.4)'} strokeWidth={l.on ? 2 : 1} />
        ))}
      </svg>

      <div className="pulse" aria-hidden="true">
        {Array.from({ length: TRAIL }, (_, k) => (
          <span key={k} ref={(el) => { dots.current[k] = el; }} style={{ width: `${7.5 - k * 0.65}px`, height: `${7.5 - k * 0.65}px` }} />
        ))}
      </div>

      <div className={`orb-big${mark?.kind === 'hit' ? ' is-hit' : ''}`} key={mark?.kind === 'hit' ? `hit-${mark.id}` : 'orb'} aria-hidden="true" style={{ ['--tone' as string]: look.body }}>
        <svg className="halo" viewBox="0 0 200 200"><circle cx="100" cy="100" r="96" fill="none" stroke="rgba(255,255,255,0.12)" /><circle cx="100" cy="100" r="84" fill="none" stroke={c} strokeWidth={1.6} strokeDasharray="1 6" strokeLinecap="round" opacity={0.8} /></svg>
        <span className="sphere" style={{ background: `radial-gradient(circle at 34% 28%, rgba(255,255,255,0.95), ${c} 34%, rgba(10,12,13,0.9) 78%)`, boxShadow: `0 0 60px -6px ${c}` }} />
      </div>
      <p className="orb-label"><span className="mono">{finding.location}</span><span className="muted small">{finding.outcome.label}</span></p>

      {gates.length === 0 && <p className="empty-tree muted">No verification record is stored for this job, so there are no gates to show.</p>}

      {gates.map((g, i) => {
        const tone = gateTone(g), on = g.key === focus, dim = onPath('gate', i) === false;
        const count = g.key === 'gate2' && finding.variants.ran > 0 ? `${finding.variants.ran - finding.variants.failures} of ${finding.variants.ran} ${RESULT.held.word}` : g.status;
        return (
          <button key={g.key} ref={(el) => { gateBtns.current[i] = el; }} type="button"
            className={`gate-node tap${on ? ' is-on' : ''}${dim ? ' is-dim' : ''}`} aria-pressed={on}
            onClick={() => onFocus(g.key)} onKeyDown={(e) => gateKey(e, i)}
            onPointerEnter={() => enter({ kind: 'gate', i })} onPointerLeave={leave}
            onFocus={() => setHover({ kind: 'gate', i })} onBlur={() => setHover(null)}
            style={{ ['--tone' as string]: tone }}>
            {mark?.kind === 'absorb' && mark.i === i && (
              <>
                <span className="shield" key={`s-${mark.id}`} aria-hidden="true" />
                <span className="impact-tag small" key={`t-${mark.id}`} aria-hidden="true">{look.word}</span>
              </>
            )}
            <span className="gate-name"><ToneIcon tone={gateGlyph(g)} color={tone} size={20} />{g.name}</span>
            <span className="gate-sub muted small">{g.title}</span>
            <span className="gate-count small">{count}</span>
          </button>
        );
      })}

      <div className="leaves">
        {leaves.map((l, i) => {
          const firing = mark?.kind === 'fire' && mark.i === i;
          return (
            <button key={`${shown}-${i}`} ref={(el) => { leafBtns.current[i] = el; }} type="button"
              className={`leaf tap${l.on ? ' is-on' : ''}${onPath('leaf', i) === false ? ' is-dim' : ''}`}
              disabled={!l.pick} aria-pressed={l.pick ? l.on : undefined} tabIndex={l.pick && !l.on ? -1 : undefined}
              aria-label={l.pick ? `Variant ${i + 1} of ${n}: ${l.text}` : undefined}
              onClick={() => pickLeaf(i)} onKeyDown={(e) => leafKey(e, i)}
              onPointerEnter={() => enter({ kind: 'leaf', i })} onPointerLeave={leave}>
              <span className={`leaf-dot${firing ? ' is-firing' : ''}`} key={firing ? `f-${mark?.id}` : 'd'}
                style={{ borderColor: isVariants ? look.body : 'rgba(255,255,255,0.4)', background: isVariants && finding.variants.result !== 'not-run' ? look.body : 'transparent', ['--tone' as string]: look.body }} />
              <span className="mono">{l.text}</span>
            </button>
          );
        })}
      </div>

      {card && (cardLeaf || cardGate) && (() => {
        const pos = card.kind === 'leaf' ? at(card.i) : { x: GATE_X, y: 50 + (card.i - focusIndex) * SPACING };
        const below = pos.y < 62;
        return (
          <div className={`node-card glass${below ? ' is-below' : ' is-above'}${card.kind === 'gate' ? ' for-gate' : ''}`} role="tooltip" key={`${card.kind}-${card.i}`}
            style={{ left: `${pos.x}%`, top: `${pos.y}%` }}>
            {cardLeaf && isVariants && (
              <>
                <span className="muted small">Variant {card.i + 1} of {n} · {finding.variants.corpus_version ?? 'corpus not recorded'}</span>
                <p className="mono card-payload">{cardLeaf.text}</p>
                <span className="outcome-label small"><span className="dot" style={{ background: look.body }} />
                  {finding.variants.result === 'mixed' ? `${finding.variants.failures} of ${n} failed; the record does not say which` : `Every variant ${look.word}`}
                </span>
                <span className="muted small">{cardLeaf.on ? 'Selected' : 'Click to replay it against the patch'}</span>
              </>
            )}
            {cardLeaf && !isVariants && (
              <>
                <span className="muted small">{focusedGate?.name} recorded</span>
                <p className="mono card-payload">{cardLeaf.text}</p>
              </>
            )}
            {cardGate && (
              <>
                <span className="gate-name small"><span className="sq" style={{ background: gateTone(cardGate) }} />{cardGate.name} · {cardGate.status}</span>
                <span className="small">{cardGate.title}</span>
                <span className="muted small">{cardGate.details.length ? `${cardGate.details.length} recorded line${cardGate.details.length === 1 ? '' : 's'}` : 'No detail recorded'}{cardGate.key === focus ? '' : ' · click to open'}</span>
              </>
            )}
          </div>
        );
      })()}

      <div className="proof-foot">
        {isVariants && n > 1 && (
          <button type="button" className={`ghost tap replay-all${playing !== null ? ' is-playing' : ''}`}
            onClick={() => (playing !== null ? stopPlay() : play(0))} style={{ ['--p' as string]: playing === null ? 0 : (playing + 1) / n }}>
            <span className="replay-bar" aria-hidden="true" />
            {playing !== null ? `Replaying ${playing + 1} of ${n} · stop` : `Replay all ${n}`}
          </button>
        )}
        <p className="muted small">
          {isVariants
            ? 'Hover for details. Pick a variant to replay it against the patch. Arrow keys move through the graph.'
            : 'Hover for details. Arrow keys move between gates.'}
          {playing !== null && ' Corpus order: the record keeps totals, not per-variant timing.'}
        </p>
      </div>
    </section>
  );
}
