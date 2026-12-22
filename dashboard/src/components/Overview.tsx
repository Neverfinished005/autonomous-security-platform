import { useEffect, useRef, useState } from 'react';
import type { AssessmentView, Finding, Tone } from '../api';
import { accent, GATE_TONE, TONE, shortHash, toneOf, variantItems } from '../theme';
import { ReviewAction } from './ReviewAction';
import { MergedAction } from './MergedAction';
import { SelectionPill } from './SelectionPill';
import { explainPlain, gateWords, kindOf, plainDetail, riskWord, statusWords, verdict, verdictDetail } from '../plain';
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
/*
 * The finding panel reads top to bottom like an incident record: what and where (FindingHead), where it
 * stands (OutcomeCard, the one status banner), how that was decided (GateList), and what to do about it
 * (Explain). Each fact appears once: the verification rows leave out the detail the banner already states,
 * and the remediation card carries only the change and the next step.
 */

const SEVERITY: Record<string, { word: string; tone: Tone }> = {
  critical: { word: 'Critical', tone: 'bad' },
  high: { word: 'High', tone: 'bad' },
  medium: { word: 'Medium', tone: 'wait' },
  low: { word: 'Low', tone: 'idle' },
};

function SeverityBadge({ severity }: { severity: string }) {
  const s = SEVERITY[severity.toLowerCase()] ?? { word: 'Unrated', tone: 'idle' as Tone };
  return <span className="sev-badge" style={{ ['--tone' as string]: TONE[s.tone] }} title={riskWord(severity)}>{s.word}</span>;
}

export function FindingHead({ finding }: { finding: Finding }) {
  const kind = kindOf(finding);
  return (
    <header className="finding-head">
      <div className="head-tags">
        <SeverityBadge severity={finding.severity} />
        <Term tip={`${finding.class_name} · ${finding.category}`}>{kind.name}</Term>
      </div>
      <h2 className="title">{finding.title}</h2>
      <dl className="facts">
        <div><dt>Location</dt><dd className="mono">{finding.location}</dd></div>
        <div><dt>Detected by</dt><dd>{finding.source_tool}</dd></div>
        <div><dt>{finding.outcome.key === 'merged' ? 'Impact, before' : 'Impact'}</dt><dd>{kind.risk}</dd></div>
      </dl>
    </header>
  );
}

export { verdict };

const ARROW = <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M5 12h14 M13 6l6 6-6 6" /></svg>;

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
  const tone = o.key === 'review' ? accent() : toneOf(finding);
  return (
    <section className="status-banner" style={{ ['--tone' as string]: tone }} aria-label="Status">
      <p className="status-kicker"><StatusDot color={tone} />{statusWords(finding)}</p>
      <p className="status-text">{verdictDetail(finding)}</p>
      {o.key === 'review' && pr ? (
        <ReviewAction key={finding.id} pr={pr} title={finding.title} />
      ) : o.key === 'merged' && pr ? (
        <MergedAction key={finding.id} findingId={finding.id} pr={pr} title={finding.title} by={finding.approvals[0]?.approver} />
      ) : (
        <button type="button" className="button tap status-action" onClick={onProof}>
          {o.key === 'inconclusive' ? 'See what was not tested' : 'View the evidence'}{ARROW}
        </button>
      )}
      {finding.patch_sha256 && (
        <button type="button" className="copy-id tap" onClick={copy} aria-label={`Copy patch id ${finding.patch_sha256}`}>
          <span className="mono">patch {shortHash(finding.patch_sha256)}</span>
          <span className="copy-word" aria-hidden="true">{copied ? 'Copied' : 'Copy'}</span>
        </button>
      )}
    </section>
  );
}

/** A small mark per check result, drawn in a -6..6 box: tick, cross, exclamation, dash, or an open dot for "waiting on you". */
const MARK = {
  pass: 'M-3.4 0.2 L-1 2.6 L3.6 -2.4',
  fail: 'M-2.8 -2.8 L2.8 2.8 M2.8 -2.8 L-2.8 2.8',
  inconclusive: 'M0 -3.4 V0.6 M0 3 V3.1',
  'n/a': 'M-2.8 0 H2.8',
  you: 'M-1.8 0 a1.8 1.8 0 1 0 3.6 0 a1.8 1.8 0 1 0 -3.6 0',
} as const;
const markOf = (status: string): string => (MARK as Record<string, string>)[status] ?? MARK['n/a'];

/** One row of the verification list: a gate that can be opened, or the merge step, which cannot. */
interface Check { key: string; name: string; tip: string; mark: string; color: string; result: string; note?: string; openable: boolean }

/*
 * Every gate and the merge step as one checklist: a result mark, the check with one line of evidence under
 * it, and the result. A row whose evidence is the sentence the status banner already shows leaves it out.
 */
export function GateList({ finding, onOpen }: { finding: Finding; onOpen?: (key: string) => void }) {
  const banner = verdict(finding);
  const gates: Check[] = finding.gates.map((g) => {
    const w = gateWords(g, finding);
    const note = g.details.map(plainDetail).find((d) => !/^Judged by the rule/.test(d) && !banner.includes(d));
    return {
      key: g.key, name: w.name, tip: `${w.checks}. Technical name: ${g.name}, ${(g.title || g.key).toLowerCase()}.`,
      mark: markOf(g.status), color: GATE_TONE[g.status] ?? TONE.idle, result: w.result, note, openable: true,
    };
  });
  const passed = finding.gates.filter((g) => g.status === 'pass').length;
  const merge = finding.outcome.key === 'merged'
    ? { result: 'merged', note: `By ${finding.approvals[0]?.approver ?? 'a person'}, on GitHub`, mark: MARK.pass, color: TONE.ok }
    : finding.outcome.key === 'review'
      ? { result: 'your call', note: 'Review and merge on GitHub', mark: MARK.you, color: accent() }
      : { result: 'not offered', note: undefined, mark: MARK['n/a'], color: TONE.idle };
  const rows: Check[] = [...gates, { key: 'merge', name: 'Merge', tip: 'A person merges the fix on GitHub. AUTOSP never merges.', openable: false, ...merge }];
  return (
    <section className="card" aria-label="Verification">
      <div className="card-head">
        <span className="section-label">Verification</span>
        {gates.length > 0 && <span className="meta-text tabular">{passed} of {gates.length} passed</span>}
      </div>
      <ul className="checks">
        {rows.map((r) => {
          const body = (
            <>
              <span className="check-icon" aria-hidden="true">
                <svg width="12" height="12" viewBox="-6 -6 12 12" fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round"><path d={r.mark} /></svg>
              </span>
              <span className="check-body">
                {onOpen ? <span className="check-name">{r.name}</span> : <Term tip={r.tip} className="check-name">{r.name}</Term>}
                {r.note && <span className="check-note">{r.note}</span>}
              </span>
              <span className="check-result">{r.result}</span>
            </>
          );
          const style = { ['--tone' as string]: r.color };
          return (
            <li key={r.key}>
              {onOpen && r.openable
                ? <button type="button" className="check tap" style={style} onClick={() => onOpen(r.key)} title={r.tip}>{body}</button>
                : <span className="check" style={style} title={onOpen ? r.tip : undefined}>{body}</span>}
            </li>
          );
        })}
      </ul>
    </section>
  );
}

/** What the fix changes and what a person should do next, with the stored record for engineers. */
export function Explain({ finding }: { finding: Finding }) {
  const plain = explainPlain(finding);
  const record = (['why', 'changed', 'next'] as const).map((k) => finding.explain[k]).filter(Boolean);
  return (
    <section className="card" aria-label="Remediation">
      <span className="section-label">Remediation</span>
      <dl className="facts is-flush">
        <div><dt>Change</dt><dd>{plain.changed}</dd></div>
        <div><dt>Next step</dt><dd>{plain.next}</dd></div>
      </dl>
      {record.length > 0 && (
        <details className="tech">
          <summary>Technical record</summary>
          {record.map((t) => <p key={t} className="mono">{t}</p>)}
        </details>
      )}
    </section>
  );
}
