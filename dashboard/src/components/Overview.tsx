import { useEffect, useRef, useState } from 'react';
import type { AssessmentView, Finding } from '../api';
import { accent, GATE_TONE, TONE, shortHash, toneOf, variantItems } from '../theme';
import { ReviewAction } from './ReviewAction';
import { MergedAction } from './MergedAction';
import { SelectionPill } from './SelectionPill';
import { explainPlain, gateWords, kindOf, riskWord, statusWords, verdict } from '../plain';
import { StateIcon, StatusDot, Term } from './ui';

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

/** Findings in the order a person acts on them: the ones that need you first, the rest after. */
export function inQueueOrder(findings: Finding[]): Finding[] {
  return [...findings.filter((f) => f.outcome.needs_you), ...findings.filter((f) => !f.outcome.needs_you)];
}

export function FindingsList({ findings, picked, onPick, total }: { findings: Finding[]; picked: string; onPick: (id: string) => void; total: number }) {
  const needs = findings.filter((f) => f.outcome.needs_you), done = findings.filter((f) => !f.outcome.needs_you);
  const row = (f: Finding) => (
    <button key={f.id} type="button" className={`row tap${f.id === picked ? ' is-on' : ''}`} aria-current={f.id === picked ? 'true' : undefined}
      data-finding={f.id} onClick={() => onPick(f.id)}>
      <StateIcon finding={f} />
      <span className="row-text">
        <span className="row-title">{f.title}</span>
        <span className="row-sub">{statusWords(f)}</span>
      </span>
    </button>
  );
  return (
    <nav className="findings panel" aria-label="Findings">
      <div className="findings-head">
        <span>Findings</span>
        <span className="meta-text keys" aria-hidden="true"><kbd>j</kbd><kbd>k</kbd> to move</span>
      </div>
      {findings.length === 0 && <p className="empty">Nothing matches that search. Pick a suggestion under the search field, or press Esc to clear it.</p>}
      <div className="findings-rows">
        {needs.length > 0 && <p className="group-head">Needs you <span>{needs.length}</span></p>}
        {needs.map(row)}
        {needs.length === 0 && findings.length === total && total > 0 && <p className="group-empty">Nothing needs you. Every finding is resolved or with someone.</p>}
        {done.length > 0 && <p className="group-head">Done <span>{done.length}</span></p>}
        {done.map(row)}
        <SelectionPill items=".row" active=".row.is-on" />
      </div>
    </nav>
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

/** One row of the verification list: a gate that can be opened, or the merge step, which cannot. */
interface Step { key: string; name: string; tip: string; color: string; result: string; openable: boolean }

/*
 * Every gate and the merge step as one compact list: a status dot, the step, and its result.
 *
 * All rows are written the same way, including merge. Merge has no gate record behind it, so it never
 * becomes a button, but it must not be the one row carrying a dotted underline and a help cursor while
 * its neighbours are plain: in a list of four steps that reads as a defect, not as an affordance.
 */
export function GateList({ finding, onOpen }: { finding: Finding; onOpen?: (key: string) => void }) {
  const gates: Step[] = finding.gates.map((g) => {
    const w = gateWords(g, finding);
    return { key: g.key, name: w.name, tip: `${w.checks}. Technical name: ${g.name}, ${(g.title || g.key).toLowerCase()}.`, color: GATE_TONE[g.status] ?? TONE.idle, result: w.result, openable: true };
  });
  const merge = finding.outcome.key === 'merged'
    ? { result: `done by ${finding.approvals[0]?.approver ?? 'a person'}`, color: TONE.ok }
    : finding.outcome.key === 'review' ? { result: 'your call, on GitHub', color: accent() } : { result: 'not offered', color: TONE.idle };
  const steps: Step[] = [...gates, {
    key: 'merge', name: 'Merge', tip: 'A person merges the fix on GitHub. AUTOSP never merges.',
    color: merge.color, result: merge.result, openable: false
  }];
  return (
    <div className="card">
      <span className="card-title">Verification</span>
      <ul className="steps">
        {steps.map((r) => (
          <li key={r.key}>
            {onOpen ? (
              r.openable ? (
                <button type="button" className="step tap" onClick={() => onOpen(r.key)} title={r.tip}>
                  <StatusDot color={r.color} /><span className="step-name">{r.name}</span><span className="step-result">{r.result}</span>
                </button>
              ) : (
                <span className="step" title={r.tip}>
                  <StatusDot color={r.color} /><span className="step-name">{r.name}</span><span className="step-result">{r.result}</span>
                </span>
              )
            ) : (
              <span className="step"><StatusDot color={r.color} /><Term tip={r.tip} className="step-name">{r.name}</Term><span className="step-result">{r.result}</span></span>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

export function FindingHead({ finding }: { finding: Finding }) {
  return (
    <div className="finding-head">
      <p className="meta-text"><Term tip={`${finding.class_name} · ${finding.category}`}>{kindOf(finding).name}</Term> · {riskWord(finding.severity)}</p>
      <h2 className="title">{finding.title}</h2>
      <p className="secondary">{where(finding.location)} Found by {finding.source_tool}.</p>
    </div>
  );
}

/** "app/db.py:15" as "In app/db.py, line 15." with the path kept in monospace. */
function where(loc: string) {
  const m = loc.match(/^(.*?):(\d+)$/);
  return m ? <>In <span className="mono">{m[1]}</span>, line {m[2]}.</> : <>In <span className="mono">{loc}</span>.</>;
}

export { verdict };

export function OutcomeCard({ finding, onProof, onCopied }: { finding: Finding; onProof: () => void; onCopied: (msg: string) => void }) {
  const o = finding.outcome;
  const pr = finding.pull_request;
  const [copied, setCopied] = useState(false);
  const timer = useRef(0);
  useEffect(() => () => clearTimeout(timer.current), []);
  const copy = async () => {
    if (!finding.patch_sha256) return;
    try {
      await navigator.clipboard.writeText(finding.patch_sha256);
      setCopied(true); onCopied('Patch id copied');
      clearTimeout(timer.current);
      timer.current = window.setTimeout(() => setCopied(false), 1600);
    } catch { onCopied('Copying was blocked by the browser'); }
  };
  return (
    <div className="card outcome">
      <span className="outcome-label is-small"><StatusDot color={toneOf(finding)} />{statusWords(finding)}</span>
      <p className="verdict">{verdict(finding)}</p>
      <p className="risk"><span className="risk-label">{o.key === 'merged' ? 'What it could have done' : 'If left unfixed'}</span>{kindOf(finding).risk}</p>
      {o.key === 'review' && pr ? (
        <ReviewAction key={finding.id} pr={pr} title={finding.title} />
      ) : o.key === 'merged' && pr ? (
        <MergedAction key={finding.id} findingId={finding.id} pr={pr} title={finding.title} by={finding.approvals[0]?.approver} />
      ) : (
        <button type="button" className="button is-primary tap" onClick={onProof}>{o.key === 'inconclusive' ? 'See what was not tested' : 'See why this needs you'}</button>
      )}
      {finding.patch_sha256 && (
        <button type="button" className="copy-id tap" onClick={copy} aria-label={`Copy patch id ${finding.patch_sha256}`}>
          <span className="mono">patch {shortHash(finding.patch_sha256)}</span>
          <span className="copy-word" aria-hidden="true">{copied ? 'Copied' : 'Copy'}</span>
        </button>
      )}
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
        <SelectionPill items=".tab" active=".tab.is-on" shape="capsule" />
      </div>
      <div role="tabpanel" key={`${finding.id}-${ask}`}>
        <p className="answer">{explainPlain(finding)[ask]}</p>
        {finding.explain[ask] && (
          <details className="tech">
            <summary>Technical details</summary>
            <p className="mono">{finding.explain[ask]}</p>
          </details>
        )}
      </div>
    </div>
  );
}
