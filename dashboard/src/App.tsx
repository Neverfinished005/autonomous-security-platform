import { useCallback, useEffect, useMemo, useState } from 'react';
import { ApiError, api, type AssessmentSummary, type AssessmentView } from './api';
import { AuditView } from './components/AuditView';
import { Header } from './components/Header';
import { ExplainBar, FindingHead, FindingsList, GateTiles, OutcomeCard, VariantBars, headline, summaryLine } from './components/Overview';
import { ProofPanel, ProofTree } from './components/ProofView';
import { LivingField } from './components/LivingField';
import { ProofRing } from './components/ProofMatrix';
import { Notice, type View } from './components/ui';
import { Sidebar } from './components/Sidebar';

interface Route { view: View; a: string | null; f: string | null }

function readRoute(): Route {
  const q = new URLSearchParams(location.hash.slice(1));
  const view = q.get('view');
  return { view: view === 'proof' || view === 'audit' ? view : 'overview', a: q.get('a'), f: q.get('f') };
}

function writeRoute(r: Route) {
  const q = new URLSearchParams();
  if (r.view !== 'overview') q.set('view', r.view);
  if (r.a) q.set('a', r.a);
  if (r.f) q.set('f', r.f);
  const hash = `#${q.toString()}`;
  if (location.hash !== hash) history.pushState(null, '', hash);
}

type Load<T> = { state: 'loading' } | { state: 'error'; message: string } | { state: 'ready'; data: T };

export function App() {
  const [route, setRoute] = useState<Route>(readRoute);
  const [list, setList] = useState<Load<AssessmentSummary[]>>({ state: 'loading' });
  const [view, setView] = useState<Load<AssessmentView>>({ state: 'loading' });
  const [query, setQuery] = useState('');
  const [variant, setVariant] = useState(0);
  const [focus, setFocus] = useState('gate2');
  const [replay, setReplay] = useState(0);

  const go = useCallback((next: Partial<Route>) => {
    setRoute((r) => {
      const merged = { ...r, ...next };
      writeRoute(merged);
      return merged;
    });
  }, []);

  useEffect(() => {
    const onPop = () => setRoute(readRoute());
    addEventListener('popstate', onPop);
    return () => removeEventListener('popstate', onPop);
  }, []);

  useEffect(() => {
    const ctl = new AbortController();
    api.assessments(ctl.signal).then(
      (data) => setList({ state: 'ready', data }),
      (err: unknown) => { if (!ctl.signal.aborted) setList({ state: 'error', message: err instanceof Error ? err.message : String(err) }); }
    );
    return () => ctl.abort();
  }, []);

  const assessmentId = route.a ?? (list.state === 'ready' ? list.data[0]?.id ?? null : null);

  useEffect(() => {
    if (!assessmentId) return undefined;
    const ctl = new AbortController();
    setView({ state: 'loading' });
    api.assessment(assessmentId, ctl.signal).then(
      (data) => setView({ state: 'ready', data }),
      (err: unknown) => {
        if (ctl.signal.aborted) return;
        const message = err instanceof ApiError && err.status === 404 ? `Assessment ${assessmentId} was not found for this tenant.` : err instanceof Error ? err.message : String(err);
        setView({ state: 'error', message });
      }
    );
    return () => ctl.abort();
  }, [assessmentId]);

  const data = view.state === 'ready' ? view.data : null;
  const finding = useMemo(() => data?.findings.find((f) => f.id === route.f) ?? data?.findings[0] ?? null, [data, route.f]);
  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (data?.findings ?? []).filter((f) => !q || `${f.title} ${f.location} ${f.outcome.label} ${f.category}`.toLowerCase().includes(q));
  }, [data, query]);

  const pick = (id: string) => {
    if (id === finding?.id) return;
    setVariant(0);
    setFocus('gate2');
    go({ f: id });
  };

  useEffect(() => {
    if (finding && !finding.gates.some((g) => g.key === focus) && finding.gates[0]) setFocus(finding.gates.find((g) => g.key === 'gate2')?.key ?? finding.gates[0].key);
  }, [finding, focus]);

  let body: JSX.Element;
  if (list.state === 'error') {
    body = <Notice title="Can't reach the dashboard server">{list.message}</Notice>;
  } else if (list.state === 'ready' && list.data.length === 0) {
    body = (
      <Notice title="No assessments yet">
        Run <code>python -m autosp run …</code> for this tenant, then reload. Each assessment appears here with its findings and audit log.
      </Notice>
    );
  } else if (view.state === 'error') {
    body = <Notice title="This assessment could not be loaded">{view.message}</Notice>;
  } else if (!data) {
    body = <div className="loading" role="status"><span className="orb think" aria-hidden="true"><i /><i /></span>Loading the assessment</div>;
  } else if (!finding) {
    body = <Notice title="No findings in this assessment">The scanner report had nothing autosp could take on, or everything was suppressed with a recorded reason.</Notice>;
  } else if (route.view === 'audit') {
    body = <AuditView view={data} />;
  } else if (route.view === 'proof') {
    body = (
      <>
        <ProofTree finding={finding} focus={focus} onFocus={setFocus} selected={variant} onSelect={setVariant} />
        <ProofPanel finding={finding} focus={focus} selected={variant} onSelect={(i) => { setFocus('gate2'); setVariant(i); }} />
      </>
    );
  } else {
    body = (
      <>
        <section className="left" aria-label="Findings">
          <div>
            <h1 className="headline">{headline(data)}</h1>
            <p className="summary">{summaryLine(data)}</p>
          </div>
          <FindingsList findings={shown} picked={finding.id} onPick={pick} needs={data.summary.needs_you} />
          <p className="fine">
            Each column is one Gate 2 attack variant, as tall as its payload. Held ones stop under the patch line; ones that got through break it.{' '}
            {data.limitations[0]}
          </p>
        </section>
        <section className="centre" aria-label="Proof ring">
          <ProofRing finding={finding} selected={variant} onSelect={setVariant} replay={replay} onGate={(k) => { setFocus(k); go({ view: 'proof' }); }} />
          <button type="button" className="glass ghost tap replay" onClick={() => setReplay((n) => n + 1)}>
            <svg width="13" height="13" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth={1.7} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M2.5 8a5.5 5.5 0 1 0 1.6-3.9 M2.5 2.5v3h3" /></svg>
            Replay the run
          </button>
          <ExplainBar finding={finding} />
        </section>
        <aside className="right glass scroll in" aria-label="Selected finding" key={finding.id}>
          <FindingHead finding={finding} />
          <OutcomeCard finding={finding} onProof={() => go({ view: 'proof' })} />
          <VariantBars finding={finding} selected={variant} onSelect={setVariant} />
          <GateTiles finding={finding} />
          <div className="actions">
            <button type="button" className="ghost tap outline" onClick={() => go({ view: 'proof' })}>Open the proof</button>
            <button type="button" className="ghost tap outline" onClick={() => go({ view: 'audit' })}>Audit trail</button>
          </div>
        </aside>
      </>
    );
  }

  return (
    <div className="page">
      <LivingField />
      <Sidebar view={route.view} onView={(v) => go({ view: v })} needsYou={data?.summary.needs_you ?? 0}
        project={data?.assessment.project ?? null} limitations={data?.limitations ?? []} />
      <Header
        assessments={list.state === 'ready' ? list.data : []}
        current={assessmentId}
        onPick={(a) => { setVariant(0); go({ a, f: null }); }}
        view={data}
        query={query}
        onQuery={setQuery}
      />
      <main className="main">{body}</main>
    </div>
  );
}
