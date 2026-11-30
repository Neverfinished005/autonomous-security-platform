import { useEffect, useRef } from 'react';
import type { Finding } from '../api';
import { GATE_TONE, RESULT, TONE, variantItems } from '../theme';
import { ToneIcon } from './ui';

interface Props {
  finding: Finding;
  selected: number;
  onSelect: (index: number) => void;
  replay: number;
  onGate: (key: string) => void;
}

const FONT = "'Inter Tight Variable', 'Inter Tight', system-ui, sans-serif";
const MONO = "'IBM Plex Mono', ui-monospace, monospace";
const OFF = 'rgba(255,255,255,0.038)';
const INK = [232, 229, 223] as const;     // warm white, same as the living field
const BREATH = 10;                         // seconds per breath of the patch line

// 5×7 dot-matrix numerals for the readout
const DIGITS: Record<string, string[]> = {
  '0': ['01110', '10001', '10011', '10101', '11001', '10001', '01110'],
  '1': ['00100', '01100', '00100', '00100', '00100', '00100', '01110'],
  '2': ['01110', '10001', '00001', '00010', '00100', '01000', '11111'],
  '3': ['11110', '00001', '00001', '01110', '00001', '00001', '11110'],
  '4': ['00010', '00110', '01010', '10010', '11111', '00010', '00010'],
  '5': ['11111', '10000', '11110', '00001', '00001', '10001', '01110'],
  '6': ['00110', '01000', '10000', '11110', '10001', '10001', '01110'],
  '7': ['11111', '00001', '00010', '00100', '01000', '01000', '01000'],
  '8': ['01110', '10001', '10001', '01110', '10001', '10001', '01110'],
  '9': ['01110', '10001', '10001', '01111', '00001', '00010', '01100'],
  '-': ['00000', '00000', '00000', '11111', '00000', '00000', '00000']
};

const clamp01 = (v: number) => (v < 0 ? 0 : v > 1 ? 1 : v);
const outCubic = (t: number) => 1 - Math.pow(1 - clamp01(t), 3);
const rgb = (c: readonly number[], a: number) => `rgba(${c[0]},${c[1]},${c[2]},${a})`;
const hex = (h: string) => [parseInt(h.slice(1, 3), 16), parseInt(h.slice(3, 5), 16), parseInt(h.slice(5, 7), 16)] as const;

/**
 * Gate 2 as a round dot-matrix instrument. One column per attack variant (a unit chart: no invented
 * marks). Each column rises from below to the patch line; its height is the payload's real length.
 * Held variants stop under the line; ones that got through break it and continue into the code.
 * The record keeps totals only, so "mixed" colours every tip the same and says so.
 */
export function ProofRing({ finding, selected, onSelect, replay, onGate }: Props) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const live = useRef({ finding, selected, onSelect });
  live.current = { finding, selected, onSelect };
  const run = useRef({ key: '', start: 0, hover: -1 });
  const redraw = useRef<() => void>(() => undefined);

  useEffect(() => { run.current.key = ''; }, [finding.id, replay]);

  useEffect(() => {
    const el = canvas.current;
    const g = el?.getContext('2d');
    if (!el || !g) return undefined;
    const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
    let W = 0, H = 0, dpr = 1, time = 0, last = 0, raf = 0;
    let geo: null | { cx: number; cy: number; p: number; R: number; cols: number[] } = null;

    const draw = () => {
      const { finding: f, selected: sel } = live.current;
      const rect = el.getBoundingClientRect();
      if (rect.width < 2 || rect.height < 2) return;
      dpr = Math.min(2, devicePixelRatio || 1);
      if (rect.width !== W || rect.height !== H) {
        W = rect.width; H = rect.height;
        el.width = Math.round(W * dpr); el.height = Math.round(H * dpr);
      }
      if (run.current.key === '') { run.current.key = f.id; run.current.start = time; }
      const t = reduce ? 1e6 : time - run.current.start;

      const { n, texts } = variantItems(f);
      const v = f.variants;
      const look = RESULT[v.result];
      const tipC = hex(v.result === 'held' ? TONE.ok : look.body);
      const R = Math.max(96, Math.min(W * 0.4, H * 0.42, 236)); // 0.4 of the width leaves room for the rim labels
      const K = 21;                                   // dots from centre to rim
      const p = R / (K + 0.5);                        // pitch
      const dot = Math.max(1.1, p * 0.26);
      const cx = Math.round(W / 2), cy = Math.round(H * 0.47);
      const inside = (gx: number, gy: number) => gx * gx + gy * gy <= K * K;
      const patchRow = 3;                             // rows below centre (+y is down)
      const step = n * 2 - 1 <= 2 * Math.floor(Math.sqrt(K * K - patchRow * patchRow)) - 4 ? 2 : 1;
      const first = -Math.floor(((n - 1) * step) / 2);
      const cols = Array.from({ length: n }, (_, i) => first + i * step);
      geo = { cx, cy, p, R, cols };

      // payload length → column length (rows below the patch line); uniform when texts are unknown
      const lens = cols.map((_, i) => texts[i]?.length ?? 0);
      const maxLen = Math.max(1, ...lens), minLen = Math.min(...lens.map((l) => l || maxLen));
      const known = texts.length === n && n > 0;
      const span = (gx: number) => Math.floor(Math.sqrt(Math.max(0, K * K - gx * gx))) - patchRow - 1;
      const colLen = cols.map((gx, i) => {
        const room = Math.max(3, span(gx));
        const k = known ? (maxLen === minLen ? 0.75 : 0.35 + 0.65 * ((lens[i] ?? 0) - minLen) / (maxLen - minLen)) : 0.7;
        return Math.max(3, Math.round(room * k));
      });

      g.setTransform(dpr, 0, 0, dpr, 0, 0);
      g.clearRect(0, 0, W, H);

      // the display: every LED, off
      g.fillStyle = OFF;
      for (let gy = -K; gy <= K; gy++) for (let gx = -K; gx <= K; gx++) {
        if (!inside(gx, gy)) continue;
        g.beginPath(); g.arc(cx + gx * p, cy + gy * p, dot, 0, Math.PI * 2); g.fill();
      }
      g.strokeStyle = 'rgba(255,255,255,0.07)'; g.lineWidth = 1;
      g.beginPath(); g.arc(cx, cy, R + p * 0.9, 0, Math.PI * 2); g.stroke();

      const lit = (gx: number, gy: number, c: readonly number[], a: number, r = dot) => {
        if (!inside(gx, gy) || a <= 0.01) return;
        g.fillStyle = rgb(c, a); g.beginPath(); g.arc(cx + gx * p, cy + gy * p, r, 0, Math.PI * 2); g.fill();
      };

      // the patch line: breathes once every ten seconds
      const breath = reduce ? 0.5 : 0.5 + 0.5 * Math.sin((time / BREATH) * Math.PI * 2);
      const lineIn = outCubic((t - 0.05) / 0.7);
      const half = Math.floor(Math.sqrt(K * K - patchRow * patchRow));
      const broken = new Set<number>();
      for (let gx = -half; gx <= half; gx++) {
        const reach = Math.abs(gx) / half;
        if (reach > lineIn) continue;
        lit(gx, patchRow, tipC, 0.32 + 0.12 * breath);
      }

      // the columns: each variant travels up to the line
      let arrived = 0;
      cols.forEach((gx, i) => {
        const L = colLen[i] ?? 3;
        const delay = 0.45 + i * 0.07, fly = 0.55;
        const q = outCubic((t - delay) / fly);
        if (q >= 1) arrived++;
        const on = i === sel, hot = i === run.current.hover;
        const head = Math.round(L * q);                 // rows lit, counted from the bottom
        const bottom = patchRow + L;
        for (let k = 0; k < head; k++) {
          const gy = bottom - k;
          const toward = (k + 1) / L;                   // 0 at the start of the column, 1 at the line
          const a = on ? 0.55 + 0.45 * toward : hot ? 0.4 + 0.45 * toward : 0.12 + 0.5 * toward;
          lit(gx, gy, on || hot ? [255, 255, 255] : INK, a);
        }
        if (v.result === 'not-run') return;
        const since = t - delay - fly;
        if (since >= 0) {
          if (v.result === 'breached') {
            broken.add(gx);
            const up = Math.min(6, Math.floor(since * 14));
            for (let k = 0; k <= up; k++) lit(gx, patchRow - k, tipC, 0.95 - k * 0.12);
          } else {
            lit(gx, patchRow + 1, on ? [255, 255, 255] : tipC, 0.95, dot * 1.15);
            if (since < 0.7 && !reduce) {                  // the line takes the hit
              const fade = 1 - since / 0.7;
              for (let d = -2; d <= 2; d++) lit(gx + d, patchRow, tipC, (0.9 - Math.abs(d) * 0.28) * fade, dot * (1.1 + 0.25 * fade));
            }
          }
        }
        if (on) { g.fillStyle = 'rgba(255,255,255,0.7)'; g.fillRect(cx + gx * p - p * 0.32, cy + (bottom + 1.4) * p, p * 0.64, 1.5); }
      });
      broken.forEach((gx) => { g.fillStyle = '#090909'; g.beginPath(); g.arc(cx + gx * p, cy + patchRow * p, dot * 1.6, 0, Math.PI * 2); g.fill(); });

      // the readout, drawn in the same dots
      const count = v.result === 'breached' ? v.failures : v.result === 'held' ? v.ran : Math.max(0, v.ran - v.failures - v.errors);
      const shown = v.result === 'not-run' || n === 0 ? '-' : String(Math.round(count * (n ? arrived / n : 1)));
      const scale = 1, dw = 5 * scale, gap = 1;
      const totalW = shown.length * dw + (shown.length - 1) * gap;
      const top = patchRow - 13;
      [...shown].forEach((ch, ci) => {
        const glyph = DIGITS[ch] ?? DIGITS['-'];
        const x0 = -Math.floor(totalW / 2) + ci * (dw + gap);
        glyph?.forEach((row, ry) => [...row].forEach((bit, rx) => {
          if (bit !== '1') return;
          for (let sy = 0; sy < scale; sy++) for (let sx = 0; sx < scale; sx++) lit(x0 + rx * scale + sx, top + ry * scale + sy, INK, 0.9, dot * 1.12);
        }));
      });
      g.textAlign = 'center'; g.font = `500 12px ${FONT}`; g.fillStyle = 'rgba(236,241,239,0.62)';
      const caption = v.result === 'not-run' || n === 0 ? (n ? `${n} variants not sent` : 'Gate 2 did not run')
        : v.result === 'breached' ? `of ${n} got through the patch` : v.result === 'mixed' ? `of ${n} held, by totals` : `of ${n} variants held`;
      g.fillText(caption, cx, cy + (top - 1.9) * p);

      // quiet labels at the rim
      g.font = `500 10.5px ${FONT}`; g.fillStyle = 'rgba(236,241,239,0.45)';
      g.textAlign = 'left'; g.fillText(f.patch_sha256 ? 'patch' : f.upgrade ? 'new pin' : 'no patch', cx + (half + 1.4) * p, cy + patchRow * p + 3.5);
      g.textAlign = 'center'; g.fillText('code', cx, cy - (K - 1.6) * p);

      // hover: the payload, under the display
      const hv = run.current.hover;
      if (hv >= 0 && hv < n) {
        const raw = texts[hv] ?? `Variant ${hv + 1} of ${n}`;
        const text = raw.length > 42 ? `${raw.slice(0, 41)}…` : raw;
        g.font = `500 12px ${MONO}`;
        const tw = g.measureText(text).width + 26, x = Math.min(W - tw / 2 - 8, Math.max(tw / 2 + 8, cx + (cols[hv] ?? 0) * p));
        const y = cy + R + p * 2.6;
        g.fillStyle = 'rgba(247,249,248,0.96)'; g.beginPath(); g.roundRect(x - tw / 2, y, tw, 28, 14); g.fill();
        g.fillStyle = '#0B0D0E'; g.fillText(text, x, y + 18);
      }
    };

    redraw.current = draw;
    const frame = (now: number) => {
      const dt = Math.min(0.05, last ? (now - last) / 1000 : 0.016);
      last = now; time += dt;
      draw();
      raf = requestAnimationFrame(frame);
    };
    const which = (e: PointerEvent | MouseEvent) => {
      if (!geo || !geo.cols.length) return -1;
      const r = el.getBoundingClientRect();
      const x = (e.clientX - r.left - geo.cx) / geo.p, y = (e.clientY - r.top - geo.cy) / geo.p;
      if (x * x + y * y > 23 * 23) return -1;
      let best = -1, bd = 1.3;
      geo.cols.forEach((gx, i) => { const d = Math.abs(gx - x); if (d < bd) { bd = d; best = i; } });
      return best;
    };
    const onMove = (e: PointerEvent) => {
      const h = which(e);
      if (h !== run.current.hover) { run.current.hover = h; el.style.cursor = h >= 0 ? 'pointer' : 'default'; }
    };
    const onLeave = () => { run.current.hover = -1; };
    const onClick = (e: MouseEvent) => { const h = which(e); if (h >= 0) live.current.onSelect(h); };
    el.addEventListener('pointermove', onMove);
    el.addEventListener('pointerleave', onLeave);
    el.addEventListener('click', onClick);
    raf = requestAnimationFrame(frame);
    return () => {
      cancelAnimationFrame(raf);
      el.removeEventListener('pointermove', onMove);
      el.removeEventListener('pointerleave', onLeave);
      el.removeEventListener('click', onClick);
    };
  }, []);

  const { n } = variantItems(finding);
  const v = finding.variants;
  const summary = n
    ? `Gate 2: ${v.ran} of ${v.expected} attack variants ran; ${v.failures} failed, ${v.errors} errored. One column per variant; column height is payload length.`
    : 'Gate 2 did not run for this finding.';
  return (
    <div className="matrix">
      <canvas ref={canvas} className="ring" role="img" aria-label={summary} />
      {finding.gates.length > 0 && (
        <ol className="gate-rail" aria-label="Verification gates, in order">
          {finding.gates.map((gate) => {
            const tone = GATE_TONE[gate.status] ?? TONE.idle;
            const glyph = (gate.status === 'pass' ? 'ok' : gate.status === 'fail' ? 'bad' : gate.status === 'inconclusive' ? 'wait' : 'idle') as 'ok' | 'bad' | 'wait' | 'idle';
            const note = gate.key === 'gate2' && v.ran > 0 ? `${v.ran - v.failures} of ${v.ran} held` : gate.status;
            return (
              <li key={gate.key} className={gate.key === 'gate2' ? 'is-shown' : undefined}>
                <button type="button" className="tap" onClick={() => onGate(gate.key)} aria-label={`${gate.name}, ${gate.title}: ${note}. Open in the proof`}>
                  <ToneIcon tone={glyph} color={tone} size={18} />
                  <span className="rail-name">{gate.name}</span>
                  <span className="rail-note" style={{ color: tone }}>{note}</span>
                </button>
              </li>
            );
          })}
        </ol>
      )}
    </div>
  );
}
