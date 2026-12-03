/*
 * The background: a still night landscape in graphite. Layered ridges lie along the bottom of the screen, each a
 * step lighter toward the horizon and edged with a hairline; above them the sky is left empty, so the proof ring
 * hangs there on its own. Neutral tones only, no gradient and no loop: the ridges settle into place once.
 *
 * The proof view is a diagram, so there the landscape steps back. Hidden from assistive technology.
 */
export type BackdropMode = 'land' | 'plain';

const W = 1600;
const H = 400;
const STEP = 16;

interface Ridge { base: number; swell: [amplitude: number, waves: number, phase: number][] }

/** Far to near. Long, shallow waves: nothing sharp, so the eye can rest on it. */
const RIDGES: Ridge[] = [
  { base: 150, swell: [[38, 1.1, 0.6], [14, 2.7, 2.1]] },
  { base: 205, swell: [[34, 1.4, 3.4], [12, 3.1, 0.4]] },
  { base: 262, swell: [[30, 0.9, 5.2], [10, 2.3, 4.0]] },
  { base: 322, swell: [[26, 1.2, 1.9], [8, 2.9, 5.5]] },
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
