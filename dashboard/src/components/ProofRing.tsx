import { useEffect, useRef } from 'react';
import type { Finding } from '../api';
import { GATE_TONE, RESULT, TONE, variantItems } from '../theme';

interface Props {
  finding: Finding;
  selected: number;
  onSelect: (index: number) => void;
  replay: number;
}

const FONT = "'Inter Tight Variable', 'Inter Tight', system-ui, sans-serif";
const MONO = "'IBM Plex Mono', ui-monospace, monospace";
const STEP = 0.075;
const FLY = 0.55;
const ease = (k: number) => 1 - Math.pow(1 - Math.min(1, Math.max(0, k)), 3);
const noise = (i: number) => {
  const s = Math.sin(i * 91.7 + 13.1) * 43758.5;
  return s - Math.floor(s);
};
const rgba = (hex: string, a: number) =>
  `rgba(${parseInt(hex.slice(1, 3), 16)},${parseInt(hex.slice(3, 5), 16)},${parseInt(hex.slice(5, 7), 16)},${a})`;

function pill(g: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number) {
  g.beginPath();
  g.roundRect(x, y, w, h, r);
}

/**
 * Gate 2 drawn as an attack: each needle is one variant fired from the centre at the ring, which
 * stands for the patch. Held variants stop at the ring; variants that got through cross it.
 * The record keeps totals only, so a partial failure is drawn as "mixed" for every needle.
 */
export function ProofRing({ finding, selected, onSelect, replay }: Props) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const live = useRef({ finding, selected, onSelect });
  live.current = { finding, selected, onSelect };
  const run = useRef({ key: '', start: 0, hover: -1 });
  const redraw = useRef<() => void>(() => undefined);

  useEffect(() => {
    run.current.key = '';
  }, [finding.id, replay]);

  useEffect(() => {
    const el = canvas.current;
    if (!el) return undefined;
    const g = el.getContext('2d');
    if (!g) return undefined;
    const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
    let W = 0, H = 0, dpr = 1, time = 0, last = 0, raf = 0;
    let geo: { cx: number; cy: number; R: number; r0: number; n: number } | null = null;

    const draw = () => {
      const { finding: f, selected: sel } = live.current;
      const rect = el.getBoundingClientRect();
      if (rect.width < 2) return;
      dpr = Math.min(2, devicePixelRatio || 1);
      if (rect.width !== W || rect.height !== H) {
        W = rect.width; H = rect.height;
        el.width = Math.round(W * dpr); el.height = Math.round(H * dpr);
      }
      if (run.current.key === '') { run.current.key = f.id; run.current.start = time; }
      const t = reduce ? 1e6 : time - run.current.start;
      const { n, texts } = variantItems(f);
      const v = f.variants, look = RESULT[v.result];
      const c = v.result === 'held' ? TONE.ok : look.body;
      const R = Math.max(96, Math.min(170, Math.min(W, H) * 0.3)), r0 = R * 0.38;
      const cx = W / 2, cy = H * 0.5;
      geo = { cx, cy, R, r0, n };
      g.setTransform(dpr, 0, 0, dpr, 0, 0);
      g.clearRect(0, 0, W, H);
      g.save();
      g.translate(cx, cy);

      const glow = g.createRadialGradient(0, 0, r0 * 0.5, 0, 0, R * 1.6);
      glow.addColorStop(0, rgba(c, 0.16)); glow.addColorStop(0.55, rgba(c, 0.05)); glow.addColorStop(1, 'rgba(0,0,0,0)');
      g.fillStyle = glow; g.beginPath(); g.arc(0, 0, R * 1.6, 0, Math.PI * 2); g.fill();
      g.save(); g.rotate(time * 0.04); g.setLineDash([2, 7]);
      g.strokeStyle = 'rgba(255,255,255,0.10)'; g.lineWidth = 1;
      g.beginPath(); g.arc(0, 0, R * 1.42, 0, Math.PI * 2); g.stroke(); g.restore();

      // needles
      const FAN = n ? Math.max(5, Math.round(96 / n)) : 0, spread = FAN > 5 ? 0.78 : 0.52;
      const sweep = (time * 0.24) % (Math.PI * 2);
      let arrived = 0;
      for (let i = 0; i < n; i++) {
        const a0 = -Math.PI / 2 + ((i + 0.5) * Math.PI * 2) / n, wedge = (Math.PI * 2) / n;
        const p = ease((t - 0.35 - i * STEP) / FLY);
        if (p >= 1) arrived++;
        const on = i === sel, hot = i === run.current.hover;
        for (let k = 0; k < FAN; k++) {
          const ang = a0 + (k / (FAN - 1) - 0.5) * wedge * spread, j = noise(i * 7 + k);
          const goal = v.result === 'not-run' ? r0 + (R - r0) * (0.28 + 0.14 * j)
            : v.result === 'breached' ? R * (1.12 + 0.2 * j)
            : v.result === 'mixed' ? R * (0.96 + 0.1 * j) : R * (0.88 + 0.1 * j);
          const breathe = reduce ? 0 : Math.sin(time * 0.628 - (i / n) * Math.PI * 2) * 1.1;
          const tip = r0 + (goal - r0) * p + (p >= 1 ? breathe : 0);
          if (tip <= r0 + 1) continue;
          const d = Math.abs(((ang - sweep + Math.PI * 3) % (Math.PI * 2)) - Math.PI), lit = Math.max(0, 1 - d / 0.9);
          const ux = Math.cos(ang), uy = Math.sin(ang), grad = g.createLinearGradient(ux * r0, uy * r0, ux * tip, uy * tip);
          grad.addColorStop(0, 'rgba(255,255,255,0)');
          if (on) { grad.addColorStop(0.7, 'rgba(255,255,255,0.55)'); grad.addColorStop(1, '#FFFFFF'); }
          else if (v.result === 'not-run') { grad.addColorStop(0.7, 'rgba(200,208,214,0.18)'); grad.addColorStop(1, 'rgba(200,208,214,0.32)'); }
          else { grad.addColorStop(0.55, rgba(c, 0.35 + 0.3 * lit)); grad.addColorStop(1, v.result === 'held' ? `rgba(240,255,250,${0.75 + 0.25 * lit})` : rgba(c, 0.95)); }
          const half = (on || hot ? 2.6 : 1.7) * (0.7 + 0.5 * j), nx = -uy, ny = ux, bx = ux * (tip - 6), by = uy * (tip - 6);
          g.fillStyle = grad; g.beginPath();
          g.moveTo(ux * r0, uy * r0); g.lineTo(bx + nx * half, by + ny * half); g.lineTo(ux * tip, uy * tip); g.lineTo(bx - nx * half, by - ny * half);
          g.closePath(); g.fill();
        }
        const since = t - 0.35 - i * STEP - FLY;
        if (v.result !== 'not-run' && since > 0 && since < 0.9 && !reduce) {
          const q = since / 0.9;
          g.strokeStyle = rgba(v.result === 'held' ? c : '#FF8C78', 0.9 * (1 - q)); g.lineWidth = 2.5 * (1 - q) + 0.5;
          g.beginPath(); g.arc(0, 0, R + (v.result === 'held' ? 0 : 6 * q), a0 - wedge * 0.4 * (0.4 + q), a0 + wedge * 0.4 * (0.4 + q)); g.stroke();
        }
      }

      // the ring: the patch under test
      g.lineWidth = 1.4; g.strokeStyle = 'rgba(255,255,255,0.24)';
      g.beginPath(); g.arc(0, 0, R, -Math.PI / 2, -Math.PI / 2 + Math.PI * 2 * ease((t - 0.1) / 0.6)); g.stroke();
      if (v.result === 'breached') {
        for (let i = 0; i < n; i++) {
          if (ease((t - 0.35 - i * STEP) / FLY) < 1) continue;
          const a0 = -Math.PI / 2 + ((i + 0.5) * Math.PI * 2) / n;
          g.strokeStyle = '#090B0C'; g.lineWidth = 4; g.beginPath(); g.arc(0, 0, R, a0 - 0.05, a0 + 0.05); g.stroke();
        }
      }
      const label = f.patch_sha256 ? 'The patch' : f.upgrade ? 'The new pin' : 'No patch to test';
      g.font = `500 10.5px ${FONT}`; g.textAlign = 'center';
      const lw = g.measureText(label).width + 16;
      g.fillStyle = 'rgba(9,11,12,0.92)'; pill(g, -lw / 2, -R - 30, lw, 20, 10); g.fill();
      g.fillStyle = 'rgba(236,241,239,0.62)'; g.fillText(label, 0, -R - 16);

      // centre
      g.fillStyle = 'rgba(12,14,15,0.92)'; g.beginPath(); g.arc(0, 0, r0 - 4, 0, Math.PI * 2); g.fill();
      g.strokeStyle = 'rgba(255,255,255,0.10)'; g.lineWidth = 1; g.stroke();
      const shown = Math.round((v.result === 'breached' ? v.failures : v.result === 'held' ? v.ran : v.ran - v.failures - v.errors) * (n ? arrived / n : 1));
      g.fillStyle = '#F4F7F5';
      if (v.result === 'not-run' || n === 0) {
        g.font = `300 ${Math.round(r0 * 0.4)}px ${FONT}`; g.fillText('Not run', 0, r0 * 0.1);
        g.font = `500 ${Math.max(11, Math.round(r0 * 0.16))}px ${FONT}`; g.fillStyle = 'rgba(236,241,239,0.7)';
        g.fillText(n ? `${n} variants waiting` : 'no attack variants', 0, r0 * 0.46);
      } else {
        g.font = `300 ${Math.round(r0 * 0.78)}px ${FONT}`; g.fillText(String(shown), 0, r0 * 0.2);
        g.font = `500 ${Math.max(11, Math.round(r0 * 0.16))}px ${FONT}`; g.fillStyle = 'rgba(236,241,239,0.7)';
        g.fillText(v.result === 'breached' ? `of ${n} got through` : v.result === 'held' ? `of ${n} held` : `of ${n} held, by totals`, 0, r0 * 0.5);
      }

      // gate tags
      const angles = [-Math.PI * 0.83, -Math.PI * 0.17, Math.PI / 2];
      f.gates.slice(0, 3).forEach((gate, gi) => {
        const p = ease((t - 0.6 - gi * 0.12) / 0.5);
        if (p <= 0) return;
        const a = angles[gi] ?? 0, ex = Math.cos(a), ey = Math.sin(a), r2 = R * (v.result === 'breached' ? 1.42 : 1.2);
        g.globalAlpha = p;
        g.font = `600 12px ${FONT}`; const w1 = g.measureText(gate.name).width;
        g.font = `500 11px ${FONT}`; const w2 = g.measureText(gate.status).width;
        const bw = Math.max(w1, w2) + 34, bh = 40, right = ex >= -0.05;
        const bx = Math.min(W / 2 - bw - 6, Math.max(-W / 2 + 6, Math.abs(ex) < 0.2 ? -bw / 2 : right ? ex * r2 + 4 : ex * r2 - bw - 4));
        const by = Math.min(H / 2 - bh - 4, ey * r2 - bh / 2 + (ey > 0.6 ? 16 : 0));
        const gc = GATE_TONE[gate.status] ?? TONE.idle;
        g.fillStyle = 'rgba(18,21,23,0.88)'; g.strokeStyle = gate.key === 'gate2' ? rgba(gc, 0.7) : 'rgba(255,255,255,0.12)';
        pill(g, bx, by, bw, bh, 12); g.fill(); g.stroke();
        g.fillStyle = gc; pill(g, bx + 11, by + 10, 9, 9, 2.5); g.fill();
        g.textAlign = 'left'; g.fillStyle = '#F4F7F5'; g.font = `600 12px ${FONT}`; g.fillText(gate.name, bx + 26, by + 18);
        g.fillStyle = 'rgba(236,241,239,0.68)'; g.font = `500 11px ${FONT}`; g.fillText(gate.status, bx + 26, by + 32);
        g.globalAlpha = 1;
      });

      const hv = run.current.hover;
      if (hv >= 0 && hv < n) {
        const a0 = -Math.PI / 2 + ((hv + 0.5) * Math.PI * 2) / n, tx = Math.cos(a0) * R * 0.68, ty = Math.sin(a0) * R * 0.68;
        const raw = texts[hv] ?? `Variant ${hv + 1} of ${n}`;
        const text = raw.length > 34 ? `${raw.slice(0, 33)}…` : raw;
        g.font = `500 12px ${MONO}`; const tw = g.measureText(text).width + 24;
        g.fillStyle = 'rgba(247,249,248,0.96)'; pill(g, tx - tw / 2, ty - 14, tw, 28, 14); g.fill();
        g.fillStyle = '#0B0D0E'; g.textAlign = 'center'; g.fillText(text, tx, ty + 4);
      }
      g.restore();
    };

    redraw.current = draw;
    const frame = (now: number) => {
      const dt = Math.min(0.05, last ? (now - last) / 1000 : 0.016);
      last = now; time += dt;
      draw();
      if (!reduce) raf = requestAnimationFrame(frame);
    };
    const which = (e: PointerEvent | MouseEvent) => {
      if (!geo || geo.n === 0) return -1;
      const r = el.getBoundingClientRect(), x = e.clientX - r.left - geo.cx, y = e.clientY - r.top - geo.cy, d = Math.hypot(x, y);
      if (d < geo.r0 || d > geo.R * 1.3) return -1;
      const a = (Math.atan2(y, x) + Math.PI / 2 + Math.PI * 4) % (Math.PI * 2);
      return Math.floor((a / (Math.PI * 2)) * geo.n) % geo.n;
    };
    const onMove = (e: PointerEvent) => {
      const h = which(e);
      if (h !== run.current.hover) { run.current.hover = h; el.style.cursor = h >= 0 ? 'pointer' : 'default'; if (reduce) draw(); }
    };
    const onLeave = () => { run.current.hover = -1; if (reduce) draw(); };
    const onClick = (e: MouseEvent) => { const h = which(e); if (h >= 0) live.current.onSelect(h); };
    const onResize = () => { if (reduce) draw(); };
    el.addEventListener('pointermove', onMove);
    el.addEventListener('pointerleave', onLeave);
    el.addEventListener('click', onClick);
    addEventListener('resize', onResize);
    raf = requestAnimationFrame(frame);
    return () => {
      cancelAnimationFrame(raf);
      el.removeEventListener('pointermove', onMove);
      el.removeEventListener('pointerleave', onLeave);
      el.removeEventListener('click', onClick);
      removeEventListener('resize', onResize);
    };
  }, []);

  // with reduced motion there is no frame loop, so draw again whenever the data changes
  useEffect(() => {
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) redraw.current();
  });

  const { n } = variantItems(finding);
  const v = finding.variants;
  const summary = n
    ? `Gate 2: ${v.ran} of ${v.expected} attack variants ran; ${v.failures} failed, ${v.errors} errored.`
    : 'Gate 2 did not run for this finding.';
  return <canvas ref={canvas} className="ring" role="img" aria-label={summary} />;
}
