import { useEffect, useRef, useState } from 'react';
import type { Finding } from '../api';
import { prefersReducedMotion } from '../merge';
import { GATE_TONE, RESULT, TONE, shortHash, toneOf, variantItems } from '../theme';
import { FindingHead, GateTiles, VariantBars } from './Overview';

interface Props {
  finding: Finding;
  focus: string;
  onFocus: (gate: string) => void;
  selected: number;
  onSelect: (i: number) => void;
}

interface Leaf { text: string; mono: boolean; on: boolean; pick?: () => void }

function leavesFor(f: Finding, focus: string, selected: number, onSelect: (i: number) => void): Leaf[] {
  if (focus === 'gate2') {
    const { n, texts } = variantItems(f);
    return Array.from({ length: n }, (_, i) => ({ text: texts[i] ?? `Variant ${i + 1}`, mono: true, on: i === selected, pick: () => onSelect(i) }));
  }
  const gate = f.gates.find((g) => g.key === focus);
  return (gate?.details ?? []).map((d) => ({ text: d, mono: true, on: false }));
}

type Pt = { x: number; y: number };
type Hover = { kind: 'gate'; key: string } | { kind: 'leaf'; i: number } | null;
interface Pulse { id: number; segs: { el: SVGPathElement; reverse: boolean }[]; ms: number; end: 'absorb' | 'hit' | 'fade' | 'arrive'; tone: string }

const TRAIL = 7;
const easeInOut = (t: number) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);

/**
 * The finding as a tree: the finding, its gates, and what the focused gate recorded.
 * Hover skims a path (everything else steps back); a click commits it. Clicking a variant replays that
 * attack: a light travels from the variant toward the code and stops where the record says it stopped.
 */
export function ProofTree({ finding, focus, onFocus, selected, onSelect }: Props) {
  const c = toneOf(finding);
  const gates = finding.gates.length ? finding.gates : [];
  const leaves = leavesFor(finding, focus, selected, onSelect);
  const look = RESULT[finding.variants.result];
  const gy = (i: number) => 50 + (i - (gates.length - 1) / 2) * 22;
  const focusIndex = Math.max(0, gates.findIndex((g) => g.key === focus));
  const n = leaves.length;
  const ly = (i: number) => (n === 1 ? 50 : 6 + (88 * (i + 0.5)) / n);
  const lx = (i: number) => 60 + 9 * Math.sin((Math.PI * (i + 0.5)) / Math.max(1, n));

  const [hover, setHover] = useState<Hover>(null);
  const [mark, setMark] = useState<{ kind: 'absorb' | 'hit'; id: number } | null>(null);
  const gateRefs = useRef<(SVGPathElement | null)[]>([]);
  const leafRefs = useRef<(SVGPathElement | null)[]>([]);
  const dots = useRef<(HTMLSpanElement | null)[]>([]);
  const raf = useRef(0);
  const seq = useRef(0);
  const prev = useRef({ focus, selected, id: finding.id });
  const leafBtns = useRef<(HTMLButtonElement | null)[]>([]);

  const run = (pulse: Pulse) => {
    cancelAnimationFrame(raf.current);
    if (prefersReducedMotion() || pulse.segs.length === 0) {
      if (pulse.end === 'absorb' || pulse.end === 'hit') setMark({ kind: pulse.end, id: pulse.id });
      return;
    }
    const lens = pulse.segs.map((s) => s.el.getTotalLength());
    const total = lens.reduce((a, b) => a + b, 0) || 1;
    const at = (t: number): Pt => {
      let d = Math.max(0, Math.min(1, t)) * total;
      for (let k = 0; k < pulse.segs.length; k++) {
        const seg = pulse.segs[k], len = lens[k] ?? 0;
        if (seg && (d <= len || k === pulse.segs.length - 1)) {
          const q = seg.el.getPointAtLength(seg.reverse ? Math.max(0, len - d) : Math.min(len, d));
          return { x: q.x, y: q.y };
        }
        d -= len;
      }
      return { x: 0, y: 0 };
    };
    const t0 = performance.now();
    let fired = false;
    const step = (now: number) => {
      const raw = (now - t0) / pulse.ms;
      const t = easeInOut(Math.min(1, raw));
      const tail = pulse.end === 'fade' ? Math.max(0, 1 - Math.max(0, raw - 0.7) / 0.3) : 1;
      dots.current.forEach((el, k) => {
        if (!el) return;
        const p = at(t - k * 0.018);
        const alive = raw < 1 + k * 0.03;
        el.style.left = `${p.x}%`;
        el.style.top = `${p.y}%`;
        el.style.opacity = alive ? String(((TRAIL - k) / TRAIL) * tail) : '0';
        el.style.background = pulse.tone;
      });
      if (raw >= 1 && !fired) { fired = true; if (pulse.end === 'absorb' || pulse.end === 'hit') setMark({ kind: pulse.end, id: pulse.id }); }
      if (raw < 1 + TRAIL * 0.03) raf.current = requestAnimationFrame(step);
      else dots.current.forEach((el) => { if (el) el.style.opacity = '0'; });
    };
    raf.current = requestAnimationFrame(step);
  };

  // replay on every committed change of variant or gate (from the tree, the bars or the pager)
  useEffect(() => {
    const was = prev.current;
    prev.current = { focus, selected, id: finding.id };
    if (was.id !== finding.id) return;
    const id = ++seq.current;
    const gate = gateRefs.current[focusIndex];
    if (was.focus !== focus) {
      if (gate) run({ id, segs: [{ el: gate, reverse: false }], ms: 700, end: 'arrive', tone: GATE_TONE[gates[focusIndex]?.status ?? ''] ?? TONE.idle });
      return;
    }
    if (focus !== 'gate2' || was.selected === selected) return;
    const leaf = leafRefs.current[selected];
    if (!leaf || !gate) return;
    const r = finding.variants.result;
    if (r === 'breached') run({ id, segs: [{ el: leaf, reverse: true }, { el: gate, reverse: true }], ms: 1300, end: 'hit', tone: look.body });
    else if (r === 'held') run({ id, segs: [{ el: leaf, reverse: true }], ms: 820, end: 'absorb', tone: look.body });
    else run({ id, segs: [{ el: leaf, reverse: true }], ms: 900, end: 'fade', tone: look.body });
  }, [focus, selected, finding.id]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => () => cancelAnimationFrame(raf.current), []);

  const onPath = (kind: 'gate' | 'leaf', i: number) => {
    if (!hover) return null;
    if (hover.kind === 'gate') return kind === 'gate' ? i === gates.findIndex((g) => g.key === hover.key) : gates[focusIndex]?.key === hover.key;
    return kind === 'gate' ? i === focusIndex : i === hover.i;
  };
  const cls = (kind: 'gate' | 'leaf', i: number, committed: boolean) => {
    const h = onPath(kind, i);
    return h === null ? (committed ? 'edge is-path' : 'edge') : h ? 'edge is-path' : 'edge is-dim';
  };
  const moveLeaf = (i: number, d: number) => {
    const j = (i + d + n) % n;
    leaves[j]?.pick?.();
    leafBtns.current[j]?.focus();
  };

  return (
    <section className={`stage proof in${hover ? ' is-skim' : ''}`} aria-label="Proof" key={finding.id}>
      <div className="stage-title">
        <p className="muted small">Proof · {finding.class_name}</p>
        <h1>{finding.title}</h1>
      </div>
      <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true" className="links">
        <defs>
          <clipPath id={`reveal-${finding.id}-${focus}`} clipPathUnits="userSpaceOnUse">
            <rect className="reveal" x="49" y="0" width="52" height="100" />
          </clipPath>
        </defs>
        {gates.map((g, i) => (
          <path key={g.key} ref={(el) => { gateRefs.current[i] = el; }} className={cls('gate', i, g.key === focus)}
            d={`M17 50 C 24 50, 24 ${gy(i)}, 31 ${gy(i)}`} vectorEffect="non-scaling-stroke"
            stroke={g.key === focus ? GATE_TONE[g.status] ?? TONE.idle : 'rgba(255,255,255,0.3)'} strokeWidth={g.key === focus ? 1.6 : 1} fill="none" />
        ))}
        <g clipPath={`url(#reveal-${finding.id}-${focus})`} key={focus}>
          {leaves.map((l, i) => (
            <path key={i} ref={(el) => { leafRefs.current[i] = el; }} className={cls('leaf', i, l.on)}
              d={`M49 ${gy(focusIndex)} C ${(49 + lx(i)) / 2} ${gy(focusIndex)}, ${(49 + lx(i)) / 2 - 2} ${ly(i)}, ${lx(i) - 0.6} ${ly(i)}`}
              vectorEffect="non-scaling-stroke" stroke={focus === 'gate2' ? look.body : 'rgba(255,255,255,0.4)'} strokeWidth={l.on ? 2 : 1.1} fill="none" />
          ))}
        </g>
      </svg>
      <div className="pulse" aria-hidden="true">
        {Array.from({ length: TRAIL }, (_, k) => <span key={k} ref={(el) => { dots.current[k] = el; }} style={{ width: `${7 - k * 0.6}px`, height: `${7 - k * 0.6}px` }} />)}
      </div>
      <div className={`orb-big${mark?.kind === 'hit' ? ' is-hit' : ''}`} key={mark?.kind === 'hit' ? `hit-${mark.id}` : 'orb'} aria-hidden="true">
        <svg className="halo" viewBox="0 0 200 200"><circle cx="100" cy="100" r="96" fill="none" stroke="rgba(255,255,255,0.12)" /><circle cx="100" cy="100" r="84" fill="none" stroke={c} strokeWidth={1.6} strokeDasharray="1 6" strokeLinecap="round" opacity={0.8} /></svg>
        <span className="sphere" style={{ background: `radial-gradient(circle at 34% 28%, rgba(255,255,255,0.95), ${c} 34%, rgba(10,12,13,0.9) 78%)`, boxShadow: `0 0 60px -6px ${c}` }} />
      </div>
      <p className="orb-label"><span className="mono">{finding.location}</span><span className="muted small">{finding.outcome.label}</span></p>
      {gates.length === 0 && <p className="empty-tree muted">No verification record is stored for this job, so there are no gates to show.</p>}
      {gates.map((g, i) => {
        const tone = GATE_TONE[g.status] ?? TONE.idle, on = g.key === focus, dim = onPath('gate', i) === false;
        return (
          <button key={g.key} type="button" className={`gate-node tap${on ? ' is-on' : ''}${dim ? ' is-dim' : ''}`} aria-pressed={on}
            onClick={() => onFocus(g.key)} onPointerEnter={() => setHover({ kind: 'gate', key: g.key })} onPointerLeave={() => setHover(null)}
            onFocus={() => setHover({ kind: 'gate', key: g.key })} onBlur={() => setHover(null)}
            style={{ top: `${gy(i)}%`, borderColor: on ? tone : undefined, boxShadow: on ? `0 0 28px -8px ${tone}` : undefined, ['--tone' as string]: tone }}>
            {on && mark?.kind === 'absorb' && <span className="absorb" key={mark.id} aria-hidden="true" />}
            <span className="gate-name"><span className="sq" style={{ background: tone }} />{g.name}</span>
            <span className="muted small">{g.title} · {g.status}</span>
          </button>
        );
      })}
      <div className="leaves" key={focus}>
        {leaves.map((l, i) => (
          <button key={i} ref={(el) => { leafBtns.current[i] = el; }} type="button"
            className={`leaf tap${l.on ? ' is-on' : ''}${onPath('leaf', i) === false ? ' is-dim' : ''}`}
            disabled={!l.pick} aria-pressed={l.pick ? l.on : undefined} tabIndex={l.pick && !l.on ? -1 : undefined}
            onClick={l.pick} onPointerEnter={() => setHover({ kind: 'leaf', i })} onPointerLeave={() => setHover(null)}
            onKeyDown={(e) => { if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); moveLeaf(i, e.key === 'ArrowDown' ? 1 : -1); } }}
            style={{ left: `${lx(i)}%`, top: `${ly(i)}%`, animationDelay: `${120 + i * 22}ms` }}>
            <span className="leaf-dot" style={{ borderColor: focus === 'gate2' ? look.body : 'rgba(255,255,255,0.4)', background: focus === 'gate2' && finding.variants.result !== 'not-run' ? look.body : 'transparent' }} />
            <span className={l.mono ? 'mono' : ''}>{l.text}</span>
          </button>
        ))}
      </div>
      {focus === 'gate2' && n > 0 && <p className="muted small proof-hint">Pick a variant to replay it against the patch. Arrow keys move between variants.</p>}
    </section>
  );
}

export function ProofPanel({ finding, focus, selected, onSelect }: Omit<Props, 'onFocus'>) {
  const gate = finding.gates.find((g) => g.key === focus);
  const { n, texts } = variantItems(finding);
  const look = RESULT[finding.variants.result];
  return (
    <aside className="right glass scroll in" aria-label="Selected evidence" key={finding.id}>
      <FindingHead finding={finding} />
      {focus === 'gate2' ? (
        <>
          <VariantBars finding={finding} selected={selected} onSelect={onSelect} />
          {n > 0 && (
            <div className="card well">
              <div className="card-head">
                <span className="muted small">Variant {selected + 1} of {n}</span>
                <span className="pager">
                  <button type="button" className="ghost tap" aria-label="Previous variant" onClick={() => onSelect((selected + n - 1) % n)}>‹</button>
                  <button type="button" className="ghost tap" aria-label="Next variant" onClick={() => onSelect((selected + 1) % n)}>›</button>
                </span>
              </div>
              <p className="mono payload">{texts[selected] ?? 'Payload text is not available for this run.'}</p>
              <span className="outcome-label small"><span className="dot" style={{ background: look.body }} />{look.word}</span>
              <span className="muted small">
                {finding.variants.result === 'mixed'
                  ? `${finding.variants.failures} of ${n} failed. The record does not say which.`
                  : `Every variant shares this result: ${finding.variants.ran} ran, ${finding.variants.failures} failed, ${finding.variants.errors} errored.`}
              </span>
            </div>
          )}
        </>
      ) : (
        <div className="card well">
          <div className="card-head"><span className="card-title">{gate?.name ?? 'Gate'} · {gate?.title}</span><span className="muted small">{gate?.status ?? 'not recorded'}</span></div>
          {(gate?.details.length ? gate.details : ['no detail recorded']).map((d, i) => <p key={i} className="mono detail">{d}</p>)}
        </div>
      )}
      <div className="card well evidence">
        <p className="muted small">Evidence</p>
        <p className="mono small">red test {shortHash(finding.red_test_sha256, 6)}</p>
        <p className="mono small">patch {shortHash(finding.patch_sha256, 6)}</p>
        <p className="mono small">corpus {finding.variants.corpus_version ?? 'not recorded'}</p>
        {finding.upgrade && <p className="small">Upgrade {finding.upgrade.package} {finding.upgrade.from} → {finding.upgrade.to}</p>}
        {finding.pull_request && <a className="small link" href={finding.pull_request.url} target="_blank" rel="noreferrer noopener">Pull request #{finding.pull_request.number}</a>}
      </div>
      <GateTiles finding={finding} />
    </aside>
  );
}
