import { useState } from 'react';
import type { AssessmentView, Finding } from '../api';
import { GATE_TONE, RESULT, TONE, gateGlyph, glyph, shortHash, toneOf, variantItems } from '../theme';
import { HoldToMerge } from './HoldToMerge';
import { StatusIcon, ToneIcon } from './ui';

export function headline(view: AssessmentView): string {
  const review = view.summary.by_outcome.review ?? 0;
  const needs = view.summary.needs_you;
  if (review === 1) return 'One fix is waiting for your merge.';
  if (review > 1) return `${review} fixes are waiting for your merge.`;
  if (needs === 1) return 'One finding needs you.';
  if (needs > 1) return `${needs} findings need you.`;
  return view.summary.total ? 'Nothing is waiting on you.' : 'No findings in this assessment.';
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
  return `${total} finding${total === 1 ? '' : 's'} from this assessment${parts.length ? `: ${parts.join(', ')}` : ''}.`;
}

export function FindingsList({ findings, picked, onPick, needs }: { findings: Finding[]; picked: string; onPick: (id: string) => void; needs: number }) {
  return (
    <div className="findings glass">
      <div className="findings-head">
        <span>Findings</span>
        <span className="muted">{needs} need you</span>
      </div>
      {findings.length === 0 && <p className="empty">No finding matches that search.</p>}
      {findings.map((f) => (
        <button key={f.id} type="button" className={`row tap${f.id === picked ? ' is-on' : ''}`} aria-pressed={f.id === picked} onClick={() => onPick(f.id)}>
          <ToneIcon tone={f.outcome.tone} color={toneOf(f)} />
          <span className="row-text">
            <span className="row-title">{f.title}</span>
            <span className="row-sub">{f.outcome.label}</span>
          </span>
        </button>
      ))}
    </div>
  );
}

export function VariantBars({ finding, selected, onSelect }: { finding: Finding; selected: number; onSelect: (i: number) => void }) {
  const { n, texts } = variantItems(finding);
  const v = finding.variants, look = RESULT[v.result];
  const lens = texts.map((t) => (t ? t.length : 0));
  const lo = Math.min(...lens), hi = Math.max(...lens);
  const known = texts.every((t) => t !== null);
  const big = v.result === 'not-run' ? 'Not run' : String(v.result === 'breached' ? v.failures : v.ran - v.failures - v.errors);
  const unit = v.result === 'breached' ? 'got through' : 'held';
  return (
    <div className="card variants">
      <div className="card-head">
        <span className="card-title">Gate 2 · attack variants</span>
        <span className="muted small">{v.rule ?? 'rule not recorded'}</span>
      </div>
      <div className="big-row">
        <span className={`big${v.result === 'not-run' ? ' is-word' : ''}`}>{big}</span>
        <span className="muted">{n ? `of ${n} ${v.result === 'not-run' ? 'waiting' : unit}` : 'no variants for this finding'}</span>
      </div>
      {n > 0 && (
        <div className="bars" key={finding.id}>
          {texts.map((t, i) => {
            const h = known && hi > lo ? 34 + (66 * ((t?.length ?? 0) - lo)) / (hi - lo) : 72;
            return (
              <button key={i} type="button" className={`bar${i === selected ? ' is-on' : ''}`} aria-pressed={i === selected}
                aria-label={t ?? `Variant ${i + 1} of ${n}`} onClick={() => onSelect(i)} style={{ opacity: v.result === 'not-run' ? 0.45 : 1 }}>
                <span className="pill" style={{ height: `${h}%`, animationDelay: `${i * 38}ms`, background: `linear-gradient(0deg, rgba(255,255,255,0.04) 0%, ${look.body} 58%, ${look.tip} 100%)`, boxShadow: i === selected ? `0 0 0 1.5px #fff, 0 0 18px ${look.body}` : `0 0 14px -4px ${look.body}` }} />
              </button>
            );
          })}
        </div>
      )}
      <p className="muted small note">
        {v.result === 'mixed'
          ? 'The record keeps totals, not a result per variant, so no single bar is marked as the one that failed.'
          : known && n ? 'One bar per variant. Taller bars are longer payloads.' : n ? 'One bar per variant.' : 'Gate 2 does not apply here.'}
        {v.corpus_version && !v.corpus_matches ? ' The payload list changed since this run, so payload text is not shown.' : ''}
      </p>
    </div>
  );
}

export function GateTiles({ finding }: { finding: Finding }) {
  const merge = finding.outcome.key === 'merged'
    ? { k1: 'Merge', k2: 'By a person', v: finding.approvals[0]?.approver ?? 'approval recorded', c: TONE.ok, d: glyph('ok') }
    : finding.outcome.key === 'review'
      ? { k1: 'Merge', k2: 'Yours', v: 'Waiting on GitHub', c: '#FFFFFF', d: glyph('you') }
      : { k1: 'Merge', k2: 'Nothing offered', v: 'No pull request', c: TONE.idle, d: glyph('idle') };
  const tiles = [
    ...finding.gates.filter((g) => g.key !== 'gate2').map((g) => ({ k1: g.name, k2: g.title || g.key, v: g.status, c: GATE_TONE[g.status] ?? TONE.idle, d: gateGlyph(g.status) })),
    merge
  ];
  return (
    <div className="tiles">
      {tiles.map((t, i) => (
        <div key={t.k1} className="tile" style={{ ['--i' as string]: i, ['--n' as string]: tiles.length }}>
          <span className="tile-k"><StatusIcon color={t.c} d={t.d} size={18} />{t.k1}</span>
          <span className="tile-title">{t.k2}</span>
          <span className="tile-v">{t.v}</span>
        </div>
      ))}
    </div>
  );
}

export function FindingHead({ finding }: { finding: Finding }) {
  return (
    <>
      <div className="kicker">
        <ToneIcon tone={finding.outcome.tone} color={toneOf(finding)} size={32} />
        <span>{finding.class_name} · {finding.category} · {finding.severity.charAt(0).toUpperCase() + finding.severity.slice(1)} severity</span>
      </div>
      <div>
        <h2 className="title">{finding.title}</h2>
        <p className="meta"><span className="mono">{finding.location}</span> · Found by {finding.source_tool}</p>
      </div>
    </>
  );
}

export function OutcomeCard({ finding, onProof }: { finding: Finding; onProof: () => void }) {
  const o = finding.outcome;
  const pr = finding.pull_request;
  return (
    <div className="card well outcome">
      <span className="outcome-label"><span className="dot" style={{ background: toneOf(finding), boxShadow: `0 0 14px ${toneOf(finding)}` }} />{o.label}</span>
      {o.reason && <span className="muted">{o.reason}</span>}
      {o.key === 'review' && pr ? (
        <HoldToMerge key={finding.id} findingId={finding.id} pr={pr} />
      ) : (
        <button type="button" className="gloss tap cta" onClick={onProof}>Open the proof</button>
      )}
      {!(o.key === 'review' && pr) && (
        <span className="muted small center">
          {o.key === 'review' ? 'Merging happens on GitHub, by you. autosp never merges.' : o.key === 'merged' ? `Merged after approval by ${finding.approvals[0]?.approver ?? 'a person'}.` : 'Nothing is offered for merge.'}
        </span>
      )}
      <span className="muted small center mono">patch {shortHash(finding.patch_sha256)}</span>
    </div>
  );
}

type Ask = 'why' | 'changed' | 'next';
const ASKS: [Ask, string][] = [['why', 'Why this outcome?'], ['changed', 'What changed?'], ['next', 'What should I do next?']];

/** Plain answers assembled by the server from this job's recorded evidence. Nothing is generated. */
export function ExplainBar({ finding }: { finding: Finding }) {
  const [ask, setAsk] = useState<Ask | null>(null);
  const [shown, setShown] = useState(finding.id);
  if (shown !== finding.id) { setShown(finding.id); setAsk(null); }
  const answer = ask ? finding.explain[ask] : '';
  return (
    <div className="explain">
      {ask && (
        <div className="glass answer" role="status" key={`${finding.id}-${ask}`}>
          <span className="orb" aria-hidden="true"><i /><i /></span>
          <div className="answer-body">
            <p className="muted small">{ASKS.find(([k]) => k === ask)?.[1]}</p>
            <p>{answer.split(' ').map((w, i) => <span key={i} className="word" style={{ animationDelay: `${i * 24}ms` }}>{w} </span>)}</p>
          </div>
          <button type="button" className="ghost tap close" aria-label="Close answer" onClick={() => setAsk(null)}>
            <svg width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="currentColor" strokeWidth={1.7} strokeLinecap="round" aria-hidden="true"><path d="M3 3l6 6M9 3 3 9" /></svg>
          </button>
        </div>
      )}
      <div className="glass askbar" role="group" aria-label="Explain this finding">
        <span className="orb" aria-hidden="true"><i /><i /></span>
        <span className="muted askbar-label">Explain</span>
        {ASKS.map(([k, label]) => (
          <button key={k} type="button" className={`chip tap${ask === k ? ' is-on' : ''}`} aria-pressed={ask === k} onClick={() => setAsk(ask === k ? null : k)}>{label}</button>
        ))}
      </div>
    </div>
  );
}
