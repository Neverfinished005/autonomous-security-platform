import { useEffect, useRef } from 'react';
import { mergeBus, prefersReducedMotion } from '../merge';

const CELL = 6;          // css px per dither cell; each cell draws one dot
const IDLE_MS = 50;      // ~20 fps while nothing happens
const ACTIVE_MS = 16;    // full rate while holding or bursting
const BURST_MS = 1700;
const BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5].map((v) => (v + 0.5) / 16);

/**
 * The dashboard's background: thin contours of a slowly moving liquid, drawn as ordered-dither dots.
 * It drifts on its own, brightens near the pointer, gathers toward the merge button while it is held,
 * and sends one starburst across the page when a hold completes. Purely decorative (aria-hidden).
 */
export function LivingField() {
  const ref = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = ref.current;
    const ctx = canvas?.getContext('2d');
    if (!canvas || !ctx) return undefined;
    const still = prefersReducedMotion();
    const off = document.createElement('canvas');
    const octx = off.getContext('2d');
    if (!octx) return undefined;

    let w = 0, h = 0, gw = 0, gh = 0, dpr = 1;
    let img: ImageData | null = null;
    let px = new Uint32Array(0);
    let raf = 0, last = 0;
    const pointer = { x: -1e5, y: -1e5, tx: -1e5, ty: -1e5 };
    const t0 = performance.now();

    const resize = () => {
      dpr = Math.min(2, devicePixelRatio || 1);
      w = innerWidth; h = innerHeight;
      gw = Math.ceil(w / CELL); gh = Math.ceil(h / CELL);
      canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
      off.width = gw * 2; off.height = gh * 2;
      img = octx.createImageData(off.width, off.height);
      px = new Uint32Array(img.data.buffer);
      ctx.imageSmoothingEnabled = false;
    };

    // RGBA packed little-endian (ABGR in the Uint32)
    const pack = (r: number, g: number, b: number, a: number) => ((a << 24) | (b << 16) | (g << 8) | r) >>> 0;

    const draw = (now: number) => {
      if (!img) return;
      const s = (now - t0) * 0.00005;
      const scale = 1 / Math.min(w, h);
      const charge = mergeBus.charge;
      const { x: ox, y: oy } = mergeBus.origin;
      const age = now - mergeBus.burstAt;
      const burst = !still && age >= 0 && age < BURST_MS ? 1 - age / BURST_MS : 0;
      const radius = burst ? Math.max(w, h) * 1.15 * (1 - Math.pow(1 - age / BURST_MS, 3)) : 0;
      pointer.x += (pointer.tx - pointer.x) * 0.12;
      pointer.y += (pointer.ty - pointer.y) * 0.12;
      px.fill(0);
      const row = gw * 2;

      for (let gy = 0; gy < gh; gy++) {
        const y = gy * CELL + CELL / 2, v = y * scale;
        for (let gx = 0; gx < gw; gx++) {
          const x = gx * CELL + CELL / 2, u = x * scale;
          let f = Math.sin(u * 2.6 + Math.sin(v * 2.1 + s * 7) * 1.3 + s * 5)
            + 0.8 * Math.sin(v * 3.3 - Math.sin(u * 1.7 - s * 6) * 1.5 - s * 4)
            + 0.45 * Math.sin((u + v) * 2.0 + s * 3);
          const dx = x - ox, dy = y - oy;
          const d = Math.sqrt(dx * dx + dy * dy);
          if (charge > 0) f += charge * 1.6 * Math.sin(d * 0.03 - (now - t0) * 0.006) * Math.exp(-d / 460);
          let ridge = 1 - Math.abs(Math.sin(f * 2.2));
          ridge *= ridge; ridge *= ridge; // ^4: thin lines
          const qx = x - pointer.x, qy = y - pointer.y;
          const near = Math.exp(-(qx * qx + qy * qy) / 45000);
          let a = ridge * (0.5 + near * 0.9 + charge * 0.9 * Math.exp(-d / 520));
          let hot = near * 0.5 + charge * Math.exp(-d / 400);
          if (burst) {
            const band = Math.exp(-(((d - radius) / 110) ** 2)) * burst;
            const wake = d < radius ? Math.exp(-(radius - d) / 260) * burst * 0.8 : 0;
            const rays = (Math.exp(-Math.abs(dy) / 5) + Math.exp(-Math.abs(dx) / 5)) * Math.exp(-d / (160 + radius * 0.6)) * burst * burst;
            a += band * 1.4 + wake * ridge * 2 + rays * 1.6;
            hot += band + wake + rays;
          }
          if (a <= (BAYER[(gx & 3) | ((gy & 3) << 2)] ?? 1)) continue;
          const k = Math.min(1, hot);
          const alpha = Math.min(255, Math.round((0.16 + 0.7 * k) * 255));
          px[gy * 2 * row + gx * 2] = pack(
            Math.round(236 - 51 * k), Math.round(241 - 75 * k), 255, alpha // white → chrome violet (#B9A6FF)
          );
        }
      }
      octx.putImageData(img, 0, 0);
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(off, 0, 0, off.width * (CELL / 2) * dpr, off.height * (CELL / 2) * dpr);
    };

    const loop = (now: number) => {
      raf = requestAnimationFrame(loop);
      const active = mergeBus.charge > 0 || now - mergeBus.burstAt < BURST_MS;
      if (now - last < (active ? ACTIVE_MS : IDLE_MS)) return;
      last = now;
      draw(now);
    };

    const onMove = (e: PointerEvent) => { pointer.tx = e.clientX; pointer.ty = e.clientY; };
    const onLeave = () => { pointer.tx = -1e5; pointer.ty = -1e5; };
    const onVis = () => {
      cancelAnimationFrame(raf);
      if (!document.hidden && !still) raf = requestAnimationFrame(loop);
    };
    const onResize = () => { resize(); draw(performance.now()); };

    resize();
    draw(performance.now());
    addEventListener('resize', onResize);
    if (!still) {
      addEventListener('pointermove', onMove, { passive: true });
      document.addEventListener('pointerleave', onLeave);
      document.addEventListener('visibilitychange', onVis);
      raf = requestAnimationFrame(loop);
    }
    return () => {
      cancelAnimationFrame(raf);
      removeEventListener('resize', onResize);
      removeEventListener('pointermove', onMove);
      document.removeEventListener('pointerleave', onLeave);
      document.removeEventListener('visibilitychange', onVis);
    };
  }, []);

  return <canvas ref={ref} className="field" aria-hidden="true" />;
}
