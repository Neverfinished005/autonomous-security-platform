import type { Finding } from '../api';
import { RESULT, shortHash, variantItems } from '../theme';
import { FindingHead, GateList, VariantBars } from './Overview';
import { gateWords, plainDetail } from '../plain';
import { StatusDot } from './ui';

interface Props {
  finding: Finding;
  focus: string;
  onFocus: (gate: string) => void;
  selected: number;
  onSelect: (i: number) => void;
}


export { ProofTree } from './ProofGraph';

export function ProofPanel({ finding, focus, selected, onSelect }: Omit<Props, 'onFocus'>) {
  const gate = finding.gates.find((g) => g.key === focus);
  const { n, texts } = variantItems(finding);
  const look = RESULT[finding.variants.result];
  return (
    <aside className="right panel scroll in" aria-label="Selected evidence" key={finding.id}>
      <FindingHead finding={finding} />
      {focus === 'gate2' ? (
        <>
          <VariantBars finding={finding} selected={selected} onSelect={onSelect} />
          {n > 0 && (
            <div className="card">
              <div className="card-head">
                <span className="meta-text">Variant {selected + 1} of {n}</span>
                <span className="pager">
                  <button type="button" className="icon-button tap" aria-label="Previous variant" onClick={() => onSelect((selected + n - 1) % n)}><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M15 6l-6 6 6 6" /></svg></button>
                  <button type="button" className="icon-button tap" aria-label="Next variant" onClick={() => onSelect((selected + 1) % n)}><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M9 6l6 6-6 6" /></svg></button>
                </span>
              </div>
              <p className="mono payload">{texts[selected] ?? 'Payload text is not available for this run.'}</p>
              <span className="outcome-label is-small"><StatusDot color={look.body} />{look.word}</span>
              <span className="caption">
                {finding.variants.result === 'mixed'
                  ? `${finding.variants.failures} of ${n} failed. The record does not say which`
                  : `Every variant shares this result: ${finding.variants.ran} ran, ${finding.variants.failures} failed, ${finding.variants.errors} errored`}
              </span>
            </div>
          )}
        </>
      ) : (
        <div className="card">
          <div className="card-head"><span className="card-title">{gate ? gateWords(gate, finding).name : 'Check'}</span><span className="meta-text">{gate ? gateWords(gate, finding).result : 'not recorded'}</span></div>
          {gate && <p className="secondary">{gateWords(gate, finding).checks}.</p>}
          {(gate?.details.length ? gate.details : ['No detail recorded']).map((d, i) => <p key={i} className="detail">{plainDetail(d)}.</p>)}
          {gate && gate.details.length > 0 && (
            <details className="tech">
              <summary>Technical details</summary>
              <p className="mono">{gate.name}, {gate.title}: {gate.status}</p>
              {gate.details.map((d, i) => <p key={i} className="mono">{d}</p>)}
            </details>
          )}
        </div>
      )}
      <div className="card evidence">
        <p className="card-title">Evidence</p>
        <p className="mono small">red test {shortHash(finding.red_test_sha256, 6)}</p>
        <p className="mono small">patch {shortHash(finding.patch_sha256, 6)}</p>
        <p className="mono small">corpus {finding.variants.corpus_version ?? 'not recorded'}</p>
        {finding.upgrade && <p className="small">Upgrade {finding.upgrade.package} {finding.upgrade.from} → {finding.upgrade.to}</p>}
        {finding.pull_request && <a className="small text-link" href={finding.pull_request.url} target="_blank" rel="noreferrer noopener">Pull request #{finding.pull_request.number}</a>}
      </div>
      <GateList finding={finding} />
    </aside>
  );
}
