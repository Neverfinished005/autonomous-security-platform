import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ApiError, api, type AssessmentSummary, type AssessmentView } from './api';
import { AuditView } from './components/AuditView';
import { Backdrop } from './components/Backdrop';
import { Header } from './components/Header';
import { Explain, FindingHead, FindingsList, GateList, OutcomeCard, headline, inQueueOrder, summaryLine } from './components/Overview';
import { gateWords, kindOf, matchesQuery, verdict } from './plain';
import { GATE_TONE, TONE, applyTheme, themeName, type ThemeName } from './theme';
import { SelectionPill } from './components/SelectionPill';
import { ProofPanel, ProofTree } from './components/ProofView';
import { ProofRing } from './components/ProofMatrix';
import { PrintSummary } from './components/PrintSummary';
import { Notice, StatusDot, useLayout, type View } from './components/ui';
import { DetailNav, LimitStrip, PhoneHome, TabBar, TopBar } from './components/Mobile';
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
  const [said, setSaid] = useState('');
  const [theme, setTheme] = useState<ThemeName>(themeName);
  /* the detail panel can slide aside to clear the view; remembered in this browser */
  const [tucked, setTucked] = useState(() => { try { return localStorage.getItem('autosp.panel.tucked') === '1'; } catch { return false; } });
  useEffect(() => { try { localStorage.setItem('autosp.panel.tucked', tucked ? '1' : '0'); } catch { /* this visit only */ } }, [tucked]);
  const [searching, setSearching] = useState(false);
  const toggleTheme = useCallback(() => {
    setTheme((t) => { const next: ThemeName = t === 'light' ? 'dark' : 'light'; applyTheme(next, true); return next; });
  }, []);
  const say = useCallback((s: string) => { setSaid(''); requestAnimationFrame(() => setSaid(s)); }, []);
  const searchRef = useRef<HTMLInputElement>(null);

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
  const finding = useMemo(() => data?.findings.find((f) => f.id === route.f) ?? (data ? inQueueOrder(data.findings)[0] : null) ?? null, [data, route.f]);
  const shown = useMemo(() => inQueueOrder((data?.findings ?? []).filter((f) => matchesQuery(f, query))), [data, query]);

  const layout = useLayout();
  const phone = layout === 'phone';

  const pick = (id: string) => {
    if (id === route.f || (!phone && id === finding?.id)) return;
    setVariant(0);
    setFocus('gate2');
    go({ f: id });
  };

  // keys: j and k move through the findings, 1 2 3 switch views, / searches, Esc clears the search
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const t = e.target as HTMLElement | null;
      const typing = !!t && (/^(INPUT|SELECT|TEXTAREA)$/.test(t.tagName) || t.isContentEditable);
      if (e.key === 'Escape' && t === searchRef.current && query) { e.preventDefault(); setQuery(''); return; }
      if (typing) return;
      if (e.key === '/') { e.preventDefault(); searchRef.current?.focus(); return; }
      if (e.key === ']') { setTucked((v) => !v); return; }
      const views: View[] = ['overview', 'proof', 'audit'];
      if (e.key === '1' || e.key === '2' || e.key === '3') { go({ view: views[Number(e.key) - 1] }); return; }
      if ((e.key === 'j' || e.key === 'k') && route.view === 'overview' && finding && shown.length) {
        e.preventDefault();
        const i = shown.findIndex((f) => f.id === finding.id);
        const next = shown[Math.min(shown.length - 1, Math.max(0, (i < 0 ? 0 : i) + (e.key === 'j' ? 1 : -1)))];
        if (next && next.id !== finding.id) {
          pick(next.id);
          say(`${next.title}. ${verdict(next)}`);
          requestAnimationFrame(() => document.querySelector<HTMLElement>(`[data-finding="${next.id}"]`)?.focus());
        }
      }
    };
    addEventListener('keydown', onKey);
    return () => removeEventListener('keydown', onKey);
  });

  // a phone screen is a new page: start it at the top
  useEffect(() => { if (phone) window.scrollTo({ top: 0 }); }, [phone, route.view, route.f]);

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
    body = (
      <div className="skeleton" role="status" aria-label="Loading the assessment">
        <div className="sk-left"><span className="sk sk-title" /><span className="sk sk-line" /><span className="sk sk-panel" /></div>
        <div className="sk sk-right" />
      </div>
    );
  } else if (!finding) {
    body = <Notice title="No findings in this assessment">The scanner report had nothing autosp could take on, or everything was suppressed with a recorded reason.</Notice>;
  } else if (route.view === 'audit') {
    body = <AuditView view={data} />;
  } else if (route.view === 'proof' && layout !== 'wide') {
    body = (
      <section className="m-proof in" aria-label="Proof" key={finding.id}>
        <div className="m-proof-side">
        <div className="m-proof-head">
          <p className="meta-text">Proof · {kindOf(finding).name}</p>
          <h1>{finding.title}</h1>
          <p className="secondary">{verdict(finding)}</p>
        </div>
        {finding.gates.length > 0 && (
          <div className="m-gates" role="group" aria-label="Show evidence for">
            {finding.gates.map((g) => {
              const w = gateWords(g, finding);
              return (
                <button key={g.key} type="button" className={`m-gate tap${focus === g.key ? ' is-on' : ''}`} aria-pressed={focus === g.key} onClick={() => setFocus(g.key)}>
                  <StatusDot color={GATE_TONE[g.status] ?? TONE.idle} />
                  <span className="m-gate-text"><span className="m-gate-name">{w.name}</span><span className="m-gate-result">{w.result}</span></span>
                </button>
              );
            })}
            <SelectionPill items=".m-gate" active=".m-gate.is-on" shape="item" />
          </div>
        )}
        </div>
        <ProofPanel finding={finding} focus={focus} selected={variant} onSelect={(i) => { setFocus('gate2'); setVariant(i); }} />
      </section>
    );
  } else if (route.view === 'proof') {
    body = (
      <>
        <ProofTree finding={finding} focus={focus} onFocus={setFocus} selected={variant} onSelect={setVariant} />
        <ProofPanel finding={finding} focus={focus} selected={variant} onSelect={(i) => { setFocus('gate2'); setVariant(i); }} />
      </>
    );
  } else {
    const ring = (
      <section className="centre" aria-label="Attack variations">
        <ProofRing finding={finding} selected={variant} onSelect={setVariant} replay={replay} />
        <p className="centre-caption">
          One column per variant, as tall as its payload
          <button type="button" className="text-button" onClick={() => setReplay((n) => n + 1)}>Replay</button>
        </p>
      </section>
    );
    const detail = (
      <>
        <FindingHead finding={finding} />
        <OutcomeCard finding={finding} onProof={() => go({ view: 'proof' })} onCopied={say} />
        {layout !== 'wide' && ring}
        <GateList finding={finding} onOpen={(k) => { setFocus(k); go({ view: 'proof' }); }} />
        <Explain finding={finding} />
        <div className="actions">
          {finding.outcome.key === 'review' || finding.outcome.key === 'merged'
            ? <button type="button" className="button tap" onClick={() => go({ view: 'proof' })}>Open the proof {!phone && <kbd>2</kbd>}</button>
            : null}
          {!phone && <button type="button" className="button tap" onClick={() => go({ view: 'audit' })}>Audit trail <kbd>3</kbd></button>}
        </div>
      </>
    );
    const intro = (
      <div className="intro">
        <h1 className="headline">{headline(data)}</h1>
        <p className="summary">{summaryLine(data)}</p>
        {layout !== 'wide' && <ChainLine view={data} />}
      </div>
    );
    if (phone && !route.f) {
      body = (
        <PhoneHome view={data} headline={headline(data)} findings={shown} all={data.findings} query={query} onQuery={setQuery}
          searching={searching || query !== ''} onCloseSearch={() => setSearching(false)} onPick={pick}
          picker={list.state === 'ready' && list.data.length > 1 ? (
            <label className="m-picker">
              <span>Assessment</span>
              <select value={assessmentId ?? ''} onChange={(e) => { setVariant(0); go({ a: e.target.value, f: null }); }}>
                {list.data.map((a) => <option key={a.id} value={a.id}>{a.id}</option>)}
              </select>
            </label>
          ) : null} />
      );
    } else if (phone) {
      body = (
        <article className="m-detail in" aria-label="Selected finding" key={finding.id}>
          <DetailNav list={shown.some((f) => f.id === finding.id) ? shown : inQueueOrder(data.findings)} current={finding}
            onBack={() => go({ f: null })} onPick={pick} />
          {detail}
        </article>
      );
    } else {
      body = (
        <>
          <section className="left" aria-label="Findings">
            {intro}
            <FindingsList findings={shown} picked={finding.id} onPick={pick} total={data.findings.length} />
            {data.limitations[0] && <p className="limit">{data.limitations[0]}</p>}
          </section>
          {layout === 'wide' && ring}
          <aside className="right panel scroll in" aria-label="Selected finding" key={finding.id}>{detail}</aside>
        </>
      );
    }
  }

  const shell = phone ? (
    <>
      <TopBar project={data?.assessment.project ?? null} theme={theme} onTheme={toggleTheme}
        searching={searching}
        onSearch={route.view === 'overview' && !route.f ? () => setSearching((v) => !v) : undefined} />
    </>
  ) : (
    <>
      <Sidebar view={route.view} onView={(v) => go({ view: v })} needsYou={data?.summary.needs_you ?? 0}
        project={data?.assessment.project ?? null} limitations={data?.limitations ?? []} />
      <Header
        assessments={list.state === 'ready' ? list.data : []}
        current={assessmentId}
        onPick={(a) => { setVariant(0); go({ a, f: null }); }}
        view={data}
        query={query}
        onQuery={setQuery}
        searchRef={searchRef}
        theme={theme}
        onTheme={toggleTheme}
        onPrint={() => window.print()}
      />
    </>
  );

  return (
    <div className={`page is-${layout}`}>
      {!phone && <Backdrop mode={route.view === 'proof' ? 'plain' : 'land'} />}
      {shell}
      <main className={`main${tucked && !phone ? ' panel-tucked' : ''}`}>
        {body}
        {!phone && finding && route.view !== 'audit' && (
          <button type="button" className="panel-toggle tap" onClick={() => setTucked((v) => !v)} aria-expanded={!tucked}
            aria-label={tucked ? 'Show the details panel' : 'Hide the details panel'} title={`${tucked ? 'Show' : 'Hide'} details  ]`}>
            <span className="panel-toggle-word">Details</span>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d={tucked ? 'M4 5h16v14H4z M15 5v14 M11 10l-2 2 2 2' : 'M4 5h16v14H4z M15 5v14 M8 10l2 2-2 2'} />
            </svg>
          </button>
        )}
      </main>
      {phone && (
        <div className="m-dock">
          <LimitStrip limitations={data?.limitations ?? []} />
          <TabBar view={route.view} onView={(v) => go({ view: v })} needsYou={data?.summary.needs_you ?? 0} />
        </div>
      )}
      <div className="sr-only" aria-live="polite">{said}</div>
      {data && <PrintSummary view={data} />}
    </div>
  );
}

/** The audit chain's state in one line, for the phone list where the header is not shown. */
function ChainLine({ view }: { view: AssessmentView }) {
  const chain = view.integrity;
  if (chain.chain_ok === undefined) return null;
  return (
    <p className={`chain ${chain.chain_ok ? 'is-ok' : 'is-bad'}`}>
      <span className="dot" aria-hidden="true" />
      {chain.chain_ok ? `Audit chain verified, ${chain.chain_rows ?? 0} entries` : `Audit chain broken at entry ${chain.broken_at_seq ?? '?'}`}
    </p>
  );
}
