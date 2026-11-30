import type { Finding } from '../api';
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

/** The finding as a tree: the finding, its three gates, and what the focused gate recorded. */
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
  return (
    <section className="stage proof in" aria-label="Proof" key={finding.id}>
      <div className="stage-title">
        <p className="muted small">Proof · {finding.class_name}</p>
        <h1>{finding.title}</h1>
      </div>
      <svg viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true" className="links">
        {gates.map((g, i) => (
          <path key={g.key} d={`M17 50 C 24 50, 24 ${gy(i)}, 31 ${gy(i)}`} vectorEffect="non-scaling-stroke"
            stroke={g.key === focus ? GATE_TONE[g.status] ?? TONE.idle : 'rgba(255,255,255,0.3)'} strokeWidth={g.key === focus ? 1.6 : 1} fill="none" />
        ))}
        {leaves.map((l, i) => (
          <path key={i} d={`M49 ${gy(focusIndex)} C ${(49 + lx(i)) / 2} ${gy(focusIndex)}, ${(49 + lx(i)) / 2 - 2} ${ly(i)}, ${lx(i) - 0.6} ${ly(i)}`}
            vectorEffect="non-scaling-stroke" stroke={focus === 'gate2' ? look.body : 'rgba(255,255,255,0.4)'} strokeWidth={l.on ? 2 : 1.1} opacity={0.85} fill="none" />
        ))}
      </svg>
      <div className="orb-big" aria-hidden="true">
        <svg className="halo" viewBox="0 0 200 200"><circle cx="100" cy="100" r="96" fill="none" stroke="rgba(255,255,255,0.12)" /><circle cx="100" cy="100" r="84" fill="none" stroke={c} strokeWidth={1.6} strokeDasharray="1 6" strokeLinecap="round" opacity={0.8} /></svg>
        <span className="sphere" style={{ background: `radial-gradient(circle at 34% 28%, rgba(255,255,255,0.95), ${c} 34%, rgba(10,12,13,0.9) 78%)`, boxShadow: `0 0 60px -6px ${c}` }} />
      </div>
      <p className="orb-label"><span className="mono">{finding.location}</span><span className="muted small">{finding.outcome.label}</span></p>
      {gates.length === 0 && <p className="empty-tree muted">No verification record is stored for this job, so there are no gates to show.</p>}
      {gates.map((g, i) => (
        <button key={g.key} type="button" className={`gate-node tap${g.key === focus ? ' is-on' : ''}`} aria-pressed={g.key === focus} onClick={() => onFocus(g.key)}
          style={{ top: `${gy(i)}%`, borderColor: g.key === focus ? GATE_TONE[g.status] ?? TONE.idle : undefined, boxShadow: g.key === focus ? `0 0 28px -8px ${GATE_TONE[g.status] ?? TONE.idle}` : undefined }}>
          <span className="gate-name"><span className="sq" style={{ background: GATE_TONE[g.status] ?? TONE.idle }} />{g.name}</span>
          <span className="muted small">{g.title} · {g.status}</span>
        </button>
      ))}
      {leaves.map((l, i) => (
        <button key={i} type="button" className={`leaf tap${l.on ? ' is-on' : ''}`} disabled={!l.pick} aria-pressed={l.pick ? l.on : undefined}
          onClick={l.pick} style={{ left: `${lx(i)}%`, top: `${ly(i)}%` }}>
          <span className="leaf-dot" style={{ borderColor: focus === 'gate2' ? look.body : 'rgba(255,255,255,0.4)', background: focus === 'gate2' && finding.variants.result !== 'not-run' ? look.body : 'transparent' }} />
          <span className={l.mono ? 'mono' : ''}>{l.text}</span>
        </button>
      ))}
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
