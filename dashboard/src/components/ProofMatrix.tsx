import { useEffect, useId, useRef } from 'react';
import type { Finding } from '../api';
import { INK, accent, RESULT, themeName, variantItems } from '../theme';

interface Props {
  finding: Finding;
  selected: number;
  onSelect: (index: number) => void;
  replay: number;
}

const FONT = "'Inter Variable', system-ui, sans-serif";
const MONO = "'JetBrains Mono Variable', ui-monospace, monospace";
// the display's neutrals, per theme: unlit dots, the dial face (the page colour, slightly open) and lit ink
const off = () => INK.a(themeName() === 'light' ? 0.09 : 0.05);
const face = () => (themeName() === 'light' ? 'rgba(255,255,255,0.84)' : 'rgba(20,20,21,0.84)');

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
 *
 * The patch line is elastic: a held variant dents it and it springs back; one that got through tears it,
 * and the tear stays open with its edges lifted. The dial takes keyboard focus (arrows step through the
 * variants, Enter replays the selected one) and draws only while something moves, then stops.
 */
export function ProofRing({ finding, selected, onSelect, replay }: Props) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const live = useRef({ finding, selected, onSelect });
  live.current = { finding, selected, onSelect };
  const run = useRef({ key: '', start: 0, hover: -1, poke: { col: -1, at: 0 } });
  const wake = useRef<() => void>(() => undefined);
  const hint = useId();

  useEffect(() => { run.current.key = ''; }, [finding.id, replay]);
  // the loop sleeps once the dial is still; anything that changes the picture wakes it
  useEffect(() => { wake.current(); }, [finding, selected, replay]);

  useEffect(() => {
    const el = canvas.current;
    const g = el?.getContext('2d');
    if (!el || !g) return undefined;
    const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
    let W = 0, H = 0, dpr = 1, time = 0, last = 0, raf = 0;
    let geo: null | { cx: number; cy: number; p: number; R: number; cols: number[] } = null;

    /** Draws one frame; returns true while anything is still moving. */
    const draw = (): boolean => {
      const { finding: f, selected: sel } = live.current;
      const rect = el.getBoundingClientRect();
      if (rect.width < 2 || rect.height < 2) return false;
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
      const tipC = hex(look.body);
      const lineC = hex(accent());
      // The label right of the dial must stay on the canvas, so on a narrow screen it limits the radius.
      const rim = f.patch_sha256 ? 'patch' : f.upgrade ? 'new pin' : 'no patch';
      g.font = `400 12px ${MONO}`;
      const R = Math.min(Math.max(96, Math.min(W * 0.4, H * 0.42, 236)), W / 2 - g.measureText(rim).width - 4);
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

      // the dial: a nearly solid face, so the moving backdrop never competes with the readout
      g.fillStyle = face();
      g.beginPath(); g.arc(cx, cy, R + p * 0.9, 0, Math.PI * 2); g.fill();

      // the display: every LED, off
      g.fillStyle = off();
      for (let gy = -K; gy <= K; gy++) for (let gx = -K; gx <= K; gx++) {
        if (!inside(gx, gy)) continue;
        g.beginPath(); g.arc(cx + gx * p, cy + gy * p, dot, 0, Math.PI * 2); g.fill();
      }
      g.strokeStyle = INK.a(0.08); g.lineWidth = 1;
      g.beginPath(); g.arc(cx, cy, R + p * 0.9, 0, Math.PI * 2); g.stroke();

      const lit = (gx: number, gy: number, c: readonly number[], a: number, r = dot, dy = 0) => {
        if (!inside(gx, gy) || a <= 0.01) return;
        g.fillStyle = rgb(c, a); g.beginPath(); g.arc(cx + gx * p, cy + gy * p + dy, r, 0, Math.PI * 2); g.fill();
      };

      // where each variant meets the line: held ones strike it, ones that got through tear it
      const since = (i: number) => t - (0.45 + i * 0.07) - 0.55;
      const hits: { gx: number; s: number }[] = [];
      const torn = new Map<number, number>();
      if (v.result !== 'not-run') cols.forEach((gx, i) => {
        const s = since(i);
        if (s < 0) return;
        if (v.result === 'breached') torn.set(gx, s); else hits.push({ gx, s });
      });
      const poke = run.current.poke, poked = poke.col >= 0 && poke.col < n ? time - poke.at : Infinity;
      if (poked < 1.8) hits.push({ gx: cols[poke.col] ?? 0, s: poked });

      // the patch line: the signature, in the accent. Elastic: each strike dents it and it rings out.
      const lineIn = outCubic((t - 0.05) / 0.7);
      const half = Math.floor(Math.sqrt(K * K - patchRow * patchRow));
      for (let gx = -half; gx <= half; gx++) {
        const reach = Math.abs(gx) / half;
        if (reach > lineIn || torn.has(gx)) continue;
        let dy = 0, struck = 0;
        if (!reduce) for (const h of hits) {
          const d = gx - h.gx, near = Math.exp(-(d * d) / 5), ring = Math.exp(-h.s * 3.2);
          dy += p * 1.1 * ring * Math.cos(h.s * 15) * near;
          struck = Math.max(struck, ring * near);
        }
        if (torn.has(gx - 1) || torn.has(gx + 1)) dy -= p * 0.35;  // the lifted edges of a tear
        lit(gx, patchRow, lineC, 0.55 + 0.35 * struck, dot, dy);
      }
      // pieces of a tear drift up into the code and fade
      if (!reduce) torn.forEach((s, gx) => {
        if (s >= 1.4) return;
        const fade = 1 - s / 1.4;
        lit(gx - 1, patchRow - 1, lineC, 0.6 * fade, dot * 0.9, -s * 1.6 * p);
        lit(gx + 1, patchRow - 1, lineC, 0.5 * fade, dot * 0.9, -s * 1.1 * p);
      });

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
          const a = on ? 0.5 + 0.5 * toward : hot ? 0.35 + 0.45 * toward : 0.1 + 0.42 * toward;
          lit(gx, gy, on ? lineC : hex(INK.t1), a);
        }
        if (v.result === 'not-run') return;
        const s = t - delay - fly;
        if (s >= 0) {
          if (v.result === 'breached') {
            const up = Math.min(6, Math.floor(s * 14));
            for (let k = 0; k <= up; k++) lit(gx, patchRow - k, tipC, 0.95 - k * 0.12);
          } else {
            lit(gx, patchRow + 1, on ? lineC : tipC, 0.95, dot * 1.1);
          }
        }
        if (on) { g.fillStyle = rgb(lineC, 0.9); g.fillRect(cx + gx * p - p * 0.32, cy + (bottom + 1.4) * p, p * 0.64, 1.5); }
      });
      torn.forEach((_s, gx) => { g.fillStyle = INK.bg; g.beginPath(); g.arc(cx + gx * p, cy + patchRow * p, dot * 1.6, 0, Math.PI * 2); g.fill(); });

      // keyboard focus: a frame around the selected column (only for keyboard focus, not a mouse click)
      const pickedCol = sel >= 0 && sel < n ? sel : -1;
      if (pickedCol >= 0 && el.matches(':focus-visible')) {
        const fx = cx + (cols[pickedCol] ?? 0) * p, L = colLen[pickedCol] ?? 3;
        g.strokeStyle = rgb(lineC, 0.95); g.lineWidth = 2;
        g.beginPath(); g.roundRect(fx - p * 0.9, cy + (patchRow + 0.5) * p, p * 1.8, (L + 1.5) * p, 6); g.stroke();
      }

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
          for (let sy = 0; sy < scale; sy++) for (let sx = 0; sx < scale; sx++) lit(x0 + rx * scale + sx, top + ry * scale + sy, hex(INK.t1), 0.92);
        }));
      });
      g.textAlign = 'center'; g.font = `400 13px ${FONT}`; g.fillStyle = INK.t2;
      const caption = v.result === 'not-run' || n === 0 ? (n ? `${n} variants not sent` : 'Gate 2 did not run')
        : v.result === 'breached' ? `of ${n} got through the patch` : v.result === 'mixed' ? `of ${n} held, by totals` : `of ${n} variants held`;
      g.fillText(caption, cx, cy + (top - 1.9) * p);

      // quiet labels at the rim
      g.font = `400 12px ${MONO}`; g.fillStyle = INK.t3;
      g.textAlign = 'left'; g.fillText(rim, cx +(half + 1.4) * p, cy + patchRow * p + 3.5);
      g.textAlign = 'center'; g.fillText('code', cx, cy - (K - 1.6) * p);

      // hover: the payload, under the display
      const hv = run.current.hover;
      if (hv >= 0 && hv < n) {
        const raw = texts[hv] ?? `Variant ${hv + 1} of ${n}`;
        const text = raw.length > 42 ? `${raw.slice(0, 41)}…` : raw;
        g.font = `500 12px ${MONO}`;
        const tw = g.measureText(text).width + 26, x = Math.min(W - tw / 2 - 8, Math.max(tw / 2 + 8, cx + (cols[hv] ?? 0) * p));
        const y = cy + R + p * 2.6;
        g.fillStyle = INK.raised; g.beginPath(); g.roundRect(x - tw / 2, y, tw, 28, 8); g.fill();
        g.strokeStyle = INK.a(0.1); g.lineWidth = 1; g.stroke();
        g.fillStyle = INK.t1; g.fillText(text, x, y + 18);
      }

      // still moving: the columns' flight, the line ringing out, a tear's pieces, a keyboard replay
      const settle = 0.45 + Math.max(0, n - 1) * 0.07 + 0.55 + 1.6;
      return !reduce && (t < settle || poked < 1.8);
    };

    // Draw only while something moves, then sleep; kick() wakes the loop.
    let running = false;
    const frame = (now: number) => {
      const dt = Math.min(0.05, last ? (now - last) / 1000 : 0.016);
      last = now; time += dt;
      if (draw()) raf = requestAnimationFrame(frame);
      else { running = false; last = 0; }
    };
    const kick = () => {
      if (running) return;
      running = true; last = 0;
      raf = requestAnimationFrame(frame);
    };
    wake.current = kick;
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
      if (h !== run.current.hover) { run.current.hover = h; el.style.cursor = h >= 0 ? 'pointer' : 'default'; kick(); }
    };
    const onLeave = () => { if (run.current.hover !== -1) { run.current.hover = -1; kick(); } };
    const onClick = (e: MouseEvent) => { const h = which(e); if (h >= 0) live.current.onSelect(h); };
    // keyboard: arrows step through the variants, Home/End jump, Enter or Space replays the selected one
    const onKey = (e: KeyboardEvent) => {
      const { finding: f, selected: sel, onSelect: pick } = live.current;
      const count = variantItems(f).n;
      if (!count) return;
      const cur = sel >= 0 && sel < count ? sel : -1;
      let next = -1;
      if (e.key === 'ArrowRight' || e.key === 'ArrowUp') next = Math.min(count - 1, cur + 1);
      else if (e.key === 'ArrowLeft' || e.key === 'ArrowDown') next = Math.max(0, cur - 1);
      else if (e.key === 'Home') next = 0;
      else if (e.key === 'End') next = count - 1;
      else if ((e.key === 'Enter' || e.key === ' ') && cur >= 0) {
        e.preventDefault();
        run.current.poke = { col: cur, at: time };
        kick();
        return;
      } else return;
      e.preventDefault();
      if (next === cur) return;
      live.current.selected = next;  // a second key press before React re-renders steps on from here
      pick(next);
    };
    el.addEventListener('pointermove', onMove);
    el.addEventListener('pointerleave', onLeave);
    el.addEventListener('click', onClick);
    el.addEventListener('keydown', onKey);
    el.addEventListener('focus', kick);
    el.addEventListener('blur', kick);
    // a new size or theme, or the fonts arriving, changes the picture while it is still
    const sized = new ResizeObserver(kick);
    sized.observe(el);
    const themed = new MutationObserver(kick);
    themed.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    document.fonts?.ready.then(kick, () => undefined);
    kick();
    return () => {
      cancelAnimationFrame(raf);
      sized.disconnect();
      themed.disconnect();
      wake.current = () => undefined;
      el.removeEventListener('pointermove', onMove);
      el.removeEventListener('pointerleave', onLeave);
      el.removeEventListener('click', onClick);
      el.removeEventListener('keydown', onKey);
      el.removeEventListener('focus', kick);
      el.removeEventListener('blur', kick);
    };
  }, []);

  const { n, texts } = variantItems(finding);
  const v = finding.variants;
  const summary = n
    ? `Gate 2: ${v.ran} of ${v.expected} attack variants ran; ${v.failures} failed, ${v.errors} errored. One column per variant; column height is payload length.`
    : 'Gate 2 did not run for this finding.';
  if (!n) {
    return (
      <div className="matrix">
        <canvas ref={canvas} className="ring" role="img" aria-label={summary} />
      </div>
    );
  }
  const cur = selected >= 0 && selected < n ? selected : 0;
  const payload = texts[cur];
  return (
    <div className="matrix">
      <canvas
        ref={canvas} className="ring" tabIndex={0} role="slider"
        aria-label="Attack variant" aria-describedby={hint}
        aria-valuemin={1} aria-valuemax={n} aria-valuenow={cur + 1}
        aria-valuetext={`Variant ${cur + 1} of ${n}${payload ? `: ${payload}` : ''}`}
      />
      <p id={hint} className="sr-only">{summary} Arrow keys step through the variants; Enter replays the selected one.</p>
    </div>
  );
}
