/*
 * The background: one low ridge in graphite along the bottom of the screen, a shade lighter than the sky and
 * edged with a hairline. Everything above it is left empty, so the proof ring hangs there on its own. Neutral
 * tones only, no gradient and no loop: the ridge settles into place once. Kept to one on purpose (calm, 2026-12-09).
 *
 * The proof view is a diagram, so there the landscape steps back. Hidden from assistive technology.
 */
export type BackdropMode = 'land' | 'plain';

const W = 1600;
const H = 400;
const STEP = 16;

interface Ridge { base: number; swell: [amplitude: number, waves: number, phase: number][] }

/** One long, shallow swell: nothing sharp, so the eye can rest on it. */
const RIDGES: Ridge[] = [
  { base: 220, swell: [[40, 1.1, 0.6], [12, 2.3, 2.1]] },
];

function outline({ base, swell }: Ridge): string {
  let d = '';
  for (let x = 0; x <= W; x += STEP) {
    const y = swell.reduce((sum, [a, n, p]) => sum - a * Math.sin((x / W) * n * Math.PI * 2 + p), base);
    d += `${x ? 'L' : 'M'}${x} ${y.toFixed(1)}`;
  }
  return d;
}

const PATHS = RIDGES.map(outline);

export function Backdrop({ mode = 'land' }: { mode?: BackdropMode }) {
  return (
    <div className={`backdrop is-${mode}`} aria-hidden="true">
      <svg className="land" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" focusable="false">
        {PATHS.map((d, i) => (
          <g key={d} className={`ridge ridge-${i + 1}`}>
            <path className="ridge-fill" d={`${d}L${W} ${H}L0 ${H}Z`} />
            <path className="ridge-crest" d={d} />
          </g>
        ))}
      </svg>
    </div>
  );
}
