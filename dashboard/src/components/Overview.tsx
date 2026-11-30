import { useState } from 'react';
import type { AssessmentView, Finding } from '../api';
import { ACCENT, GATE_TONE, RESULT, TONE, shortHash, toneOf, variantItems } from '../theme';
import { SlideToMerge } from './SlideToMerge';
import { StatusDot } from './ui';

export function headline(view: AssessmentView): string {
  const review = view.summary.by_outcome.review ?? 0;
  const needs = view.summary.needs_you;
  if (review === 1) return 'One fix is waiting for your merge';
  if (review > 1) return `${review} fixes are waiting for your merge`;
  if (needs === 1) return 'One finding needs you';
  if (needs > 1) return `${needs} findings need you`;
  return view.summary.total ? 'Nothing is waiting on you' : 'No findings in this assessment';
}

const WORDS: [string, string][] = [
  ['merged', 'merged'], ['review', 'awaiting your review'], ['escalated', 'escalated'], ['inconclusive', 'inconclusive'],
  ['rejected', 'rejected'], ['rolled-back', 'rolled back'], ['interrupted', 'interrupted'], ['running', 'in progress'],
  ['suppressed', 'suppressed'], ['not-run', 'not processed'], ['cancelled', 'cancelled']
];

export function summaryLine(view: AssessmentView): string {
  const parts = WORDS.flatMap(([k, w]) => {
    const n = view.summary.by_outcome[k as keyof typeof view.summary.by_outcome] ?? 0;
    return n ? [`${n} ${w}`] : [];
  });
  const total = view.summary.total;
  return `${total} finding${total === 1 ? '' : 's'} in this assessment${parts.length ? `: ${parts.join(', ')}` : ''}`;
}

export function FindingsList({ findings, picked, onPick, needs }: { findings: Finding[]; picked: string; onPick: (id: string) => void; needs: number }) {
  return (
    <div className="findings panel">
      <div className="findings-head">
        <span>Findings</span>
        <span className="meta-text">{needs} need you</span>
      </div>
      {findings.length === 0 && <p className="empty">No finding matches that search</p>}
      <div className="findings-rows">
        {findings.map((f) => (
          <button key={f.id} type="button" className={`row tap${f.id === picked ? ' is-on' : ''}`} aria-pressed={f.id === picked} onClick={() => onPick(f.id)}>
            <StatusDot color={toneOf(f)} />
            <span className="row-text">
              <span className="row-title">{f.title}</span>
              <span className="row-sub">{f.outcome.label}</span>
            </span>
          </button>
        ))}
      </div>
    </div>
  );
}

/** Gate 2 as one thin bar per variant, for the proof page. Neutral bars; the selected one carries the accent. */
export function VariantBars({ finding, selected, onSelect }: { finding: Finding; selected: number; onSelect: (i: number) => void }) {
  const { n, texts } = variantItems(finding);
  const v = finding.variants;
  const lens = texts.map((t) => (t ? t.length : 0));
  const lo = Math.min(...lens), hi = Math.max(...lens);
  const known = texts.every((t) => t !== null);
  const big = v.result === 'not-run' ? 'Not run' : String(v.result === 'breached' ? v.failures : v.ran - v.failures - v.errors);
  const unit = v.result === 'breached' ? 'got through' : 'held';
  return (
    <div className="card">
      <div className="card-head">
        <span className="card-title">Gate 2 attack variants</span>
        <span className="meta-text mono">{v.rule ?? 'rule not recorded'}</span>
      </div>
      <div className="figure-row">
        <span className={`figure${v.result === 'not-run' ? ' is-word' : ''}`}>{big}</span>
        <span className="secondary">{n ? `of ${n} ${v.result === 'not-run' ? 'waiting' : unit}` : 'no variants for this finding'}</span>
      </div>
      {n > 0 && (
        <div className="bars" role="group" aria-label="One bar per variant">
          {texts.map((t, i) => {
            const h = known && hi > lo ? 30 + (70 * ((t?.length ?? 0) - lo)) / (hi - lo) : 70;
            return (
              <button key={i} type="button" className={`bar${i === selected ? ' is-on' : ''}`} aria-pressed={i === selected}
                aria-label={t ?? `Variant ${i + 1} of ${n}`} onClick={() => onSelect(i)}>
                <span className="bar-fill" style={{ height: `${h}%` }} />
              </button>
            );
          })}
        </div>
      )}
      <p className="caption">
        {v.result === 'mixed'
          ? 'The record keeps totals, not a result per variant, so no bar is marked as the one that failed'
          : known && n ? 'One bar per variant, as tall as its payload' : n ? 'One bar per variant' : 'Gate 2 does not apply here'}
        {v.corpus_version && !v.corpus_matches ? '. The payload list changed since this run, so payload text is not shown' : ''}
      </p>
    </div>
  );
}

/** Every gate and the merge step as one compact list: a status dot, the step, and its result. */
export function GateList({ finding, onOpen }: { finding: Finding; onOpen?: (key: string) => void }) {
  const v = finding.variants;
  const rows = finding.gates.map((g) => ({
    key: g.key, name: g.name, title: g.title || g.key, color: GATE_TONE[g.status] ?? TONE.idle,
    result: g.key === 'gate2' && v.ran > 0 ? `${v.ran - v.failures} of ${v.ran} ${RESULT.held.word}` : g.status
  }));
  const merge = finding.outcome.key === 'merged'
    ? { result: `by ${finding.approvals[0]?.approver ?? 'a person'}`, color: TONE.ok }
    : finding.outcome.key === 'review' ? { result: 'yours, on GitHub', color: ACCENT } : { result: 'nothing offered', color: TONE.idle };
  return (
    <div className="card">
      <span className="card-title">Verification</span>
      <ul className="steps">
        {rows.map((r) => (
          <li key={r.key}>
            {onOpen ? (
              <button type="button" className="step tap" onClick={() => onOpen(r.key)}>
                <StatusDot color={r.color} /><span className="step-name">{r.name}</span><span className="step-title">{r.title}</span><span className="step-result mono">{r.result}</span>
              </button>
            ) : (
              <span className="step"><StatusDot color={r.color} /><span className="step-name">{r.name}</span><span className="step-title">{r.title}</span><span className="step-result mono">{r.result}</span></span>
            )}
          </li>
        ))}
        <li>
          <span className="step"><StatusDot color={merge.color} /><span className="step-name">Merge</span><span className="step-title">By a person</span><span className="step-result mono">{merge.result}</span></span>
        </li>
      </ul>
    </div>
  );
}

export function FindingHead({ finding }: { finding: Finding }) {
  return (
    <div className="finding-head">
      <p className="meta-text">{finding.class_name} · {finding.category} · {finding.severity.charAt(0).toUpperCase() + finding.severity.slice(1)} severity</p>
      <h2 className="title">{finding.title}</h2>
      <p className="secondary"><span className="mono">{finding.location}</span> found by {finding.source_tool}</p>
    </div>
  );
}

export function OutcomeCard({ finding, onProof }: { finding: Finding; onProof: () => void }) {
  const o = finding.outcome;
  const pr = finding.pull_request;
  return (
    <div className="card outcome">
      <span className="outcome-label"><StatusDot color={toneOf(finding)} />{o.label}</span>
      {o.reason && <span className="secondary">{o.reason}</span>}
      {o.key === 'review' && pr ? (
        <SlideToMerge key={finding.id} findingId={finding.id} pr={pr} />
      ) : (
        <>
          <button type="button" className="button is-primary tap" onClick={onProof}>Open the proof</button>
          <span className="caption">
            {o.key === 'merged' ? `Merged after approval by ${finding.approvals[0]?.approver ?? 'a person'}` : 'Nothing is offered for merge'}
          </span>
        </>
      )}
      <span className="caption mono">patch {shortHash(finding.patch_sha256)}</span>
    </div>
  );
}

type Ask = 'why' | 'changed' | 'next';
const ASKS: [Ask, string][] = [['why', 'Why'], ['changed', 'What changed'], ['next', 'Next step']];

/** Plain answers assembled by the server from this job's recorded evidence. Nothing is generated. */
export function Explain({ finding }: { finding: Finding }) {
  const [ask, setAsk] = useState<Ask>('why');
  const [shown, setShown] = useState(finding.id);
  if (shown !== finding.id) { setShown(finding.id); setAsk('why'); }
  return (
    <div className="card explain">
      <div className="tabs" role="tablist" aria-label="Explain this finding">
        {ASKS.map(([k, label]) => (
          <button key={k} type="button" role="tab" aria-selected={ask === k} className={`tab${ask === k ? ' is-on' : ''}`} onClick={() => setAsk(k)}>{label}</button>
        ))}
      </div>
      <p className="answer" role="tabpanel" key={`${finding.id}-${ask}`}>{finding.explain[ask]}</p>
    </div>
  );
}
