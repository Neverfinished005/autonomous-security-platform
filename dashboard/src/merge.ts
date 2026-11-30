/**
 * Shared state for the hold-to-merge moment. The button writes it; the living field and the CSS read it.
 * Kept outside React so a 60 fps hold never re-renders the tree: the canvas reads `mergeBus` each frame and
 * the stylesheet reads `--charge` and `data-merge` on <html>.
 */
export interface Point { x: number; y: number }

type Phase = 'idle' | 'charging' | 'burst';

const root = document.documentElement;
let burstTimer = 0;

export const mergeBus = {
  charge: 0,
  origin: { x: 0, y: 0 } as Point,
  /** performance.now() of the last completed hold, or -Infinity. */
  burstAt: Number.NEGATIVE_INFINITY,

  setCharge(charge: number, origin: Point) {
    this.charge = charge;
    this.origin = origin;
    root.style.setProperty('--charge', charge.toFixed(3));
    if (phase() !== 'burst') setPhase(charge > 0 ? 'charging' : 'idle');
  },

  burst(origin: Point) {
    this.origin = origin;
    this.charge = 0;
    this.burstAt = performance.now();
    root.style.setProperty('--charge', '0');
    setPhase('burst');
    clearTimeout(burstTimer);
    burstTimer = window.setTimeout(() => setPhase('idle'), 2600);
  }
};

function phase(): Phase {
  return (root.dataset.merge as Phase | undefined) ?? 'idle';
}

function setPhase(p: Phase) {
  if (root.dataset.merge !== p) root.dataset.merge = p;
}

export function prefersReducedMotion(): boolean {
  return matchMedia('(prefers-reduced-motion: reduce)').matches;
}
