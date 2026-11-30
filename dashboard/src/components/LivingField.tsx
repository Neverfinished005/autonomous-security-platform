import { useEffect, useRef } from 'react';
import { mergeBus, prefersReducedMotion } from '../merge';

const CELL = 7;            // css px per dot
const FRAME_MS = 33;       // a steady 30 fps: slow motion needs even frames more than many frames
const BREATH_MS = 10000;   // one breath every 10 s (~0.1 Hz, the resonance-breathing pace)
const BLOOM_MS = 2600;

/**
 * The dashboard's background, kept in the periphery: faint contours of a very slow liquid drawn as a
 * dot grid. Every dot fades continuously (no on/off flicker), the whole field breathes once every ten
 * seconds, the pointer warms it a little through a spring, a held merge brightens it around the button,
 * and a completed merge sends one soft ring outwards. aria-hidden; reduced motion draws one still frame.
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
    // pointer and charge are followed through critically damped springs, never bound directly
    const pointer = { x: -1e5, y: -1e5, vx: 0, vy: 0, tx: -1e5, ty: -1e5 };
    const glow = { v: 0, vel: 0 };
    const t0 = performance.now();

    const resize = () => {
      dpr = Math.min(2, devicePixelRatio || 1);
      w = innerWidth; h = innerHeight;
      gw = Math.ceil(w / CELL); gh = Math.ceil(h / CELL);
      canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
      off.width = gw * 3; off.height = gh * 3;
      img = octx.createImageData(off.width, off.height);
      px = new Uint32Array(img.data.buffer);
      ctx.imageSmoothingEnabled = false;
    };

    const spring = (s: { v: number; vel: number }, target: number, dt: number, omega: number) => {
      const f = 1 + 2 * dt * omega, oo = omega * omega, hoo = dt * oo, hhoo = dt * hoo;
      const det = 1 / (f + hhoo);
      const v = (f * s.v + dt * s.vel + hhoo * target) * det;
      s.vel = (s.vel + hoo * (target - s.v)) * det;
      s.v = v;
    };

    const draw = (now: number, dt: number) => {
      if (!img) return;
      const el = now - t0;
      const s = el * 0.000022;
      const breath = 0.86 + 0.14 * Math.sin((el / BREATH_MS) * Math.PI * 2);
      const scale = 1 / Math.min(w, h);

      if (pointer.tx > -1e4 && pointer.x < -1e4) { pointer.x = pointer.tx; pointer.y = pointer.ty; }
      const sx = { v: pointer.x, vel: pointer.vx }, sy = { v: pointer.y, vel: pointer.vy };
      spring(sx, pointer.tx, dt, 4); spring(sy, pointer.ty, dt, 4);
      pointer.x = sx.v; pointer.vx = sx.vel; pointer.y = sy.v; pointer.vy = sy.vel;
      spring(glow, mergeBus.charge, dt, 6);
      const charge = Math.max(0, glow.v);

      const { x: ox, y: oy } = mergeBus.origin;
      const age = el - (mergeBus.burstAt - t0);
      const bt = !still && age >= 0 && age < BLOOM_MS ? age / BLOOM_MS : -1;
      const fade = bt >= 0 ? 1 - bt : 0;
      const radius = bt >= 0 ? Math.max(w, h) * 1.1 * (1 - Math.pow(1 - bt, 4)) : 0;

      px.fill(0);
      const row = gw * 3;
      for (let gy = 0; gy < gh; gy++) {
        const y = gy * CELL + CELL / 2, v = y * scale;
        for (let gx = 0; gx < gw; gx++) {
          const x = gx * CELL + CELL / 2, u = x * scale;
          const dx = x - ox, dy = y - oy, d = Math.sqrt(dx * dx + dy * dy);
          let f = Math.sin(u * 2.2 + Math.sin(v * 1.8 + s * 7) * 1.2 + s * 5)
            + 0.75 * Math.sin(v * 2.8 - Math.sin(u * 1.5 - s * 6) * 1.3 - s * 4)
            + 0.4 * Math.sin((u + v) * 1.7 + s * 3);
          if (charge > 0.001) f += charge * 0.9 * Math.exp(-d / 520);
          let ridge = 1 - Math.abs(Math.sin(f * 2.0));
          ridge *= ridge; ridge *= ridge * ridge; // ^6
          const qx = x - pointer.x, qy = y - pointer.y;
          const near = Math.exp(-(qx * qx + qy * qy) / 70000);
          const lift = charge * Math.exp(-d / 560);
          let a = ridge * (0.16 * breath + near * 0.12 + lift * 0.45);
          let warm = near * 0.25 + lift;
          if (fade > 0) {
            const band = Math.exp(-(((d - radius) / 170) ** 2)) * fade * fade;
            a += band * (0.1 + ridge * 0.5);
            warm += band;
          }
          if (a < 0.012) continue;
          const k = Math.min(1, warm);
          const alpha = Math.min(255, Math.round(Math.min(0.85, a) * 255));
          // warm white (#E8E5DF) easing toward a soft lavender (#C9BEF2)
          const r = Math.round(232 - 31 * k), g = Math.round(229 - 39 * k), b = Math.round(223 + 19 * k);
          px[gy * 3 * row + gx * 3 + row + 1] = ((alpha << 24) | (b << 16) | (g << 8) | r) >>> 0;
        }
      }
      octx.putImageData(img, 0, 0);
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(off, 0, 0, off.width * (CELL / 3) * dpr, off.height * (CELL / 3) * dpr);
    };

    const loop = (now: number) => {
      raf = requestAnimationFrame(loop);
      if (now - last < FRAME_MS) return;
      const dt = Math.min(0.1, (now - last) / 1000);
      last = now;
      draw(now, dt);
    };

    const onMove = (e: PointerEvent) => { pointer.tx = e.clientX; pointer.ty = e.clientY; };
    const onLeave = () => { pointer.tx = -1e5; pointer.ty = -1e5; pointer.x = -1e5; pointer.y = -1e5; };
    const onVis = () => {
      cancelAnimationFrame(raf);
      if (!document.hidden && !still) { last = performance.now(); raf = requestAnimationFrame(loop); }
    };
    const onResize = () => { resize(); draw(performance.now(), 0); };

    resize();
    draw(performance.now(), 0);
    addEventListener('resize', onResize);
    if (!still) {
      addEventListener('pointermove', onMove, { passive: true });
      document.documentElement.addEventListener('pointerleave', onLeave);
      document.addEventListener('visibilitychange', onVis);
      last = performance.now();
      raf = requestAnimationFrame(loop);
    }
    return () => {
      cancelAnimationFrame(raf);
      removeEventListener('resize', onResize);
      removeEventListener('pointermove', onMove);
      document.documentElement.removeEventListener('pointerleave', onLeave);
      document.removeEventListener('visibilitychange', onVis);
    };
  }, []);

  return <canvas ref={ref} className="field" aria-hidden="true" />;
}
