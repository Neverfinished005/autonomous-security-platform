import type { AssessmentView, Finding } from '../api';
import { day } from '../theme';
import { gateWords, kindOf, riskWord, statusWords, verdict } from '../plain';
import { headline, inQueueOrder, summaryLine } from './Overview';

/*
 * The printed page: a summary someone can hand to a manager or attach to a ticket. It is hidden on screen
 * and is the only thing the print stylesheet shows, so the glass, the canvases and the controls never reach
 * paper. Everything here is plain words built from the same evidence as the screen; nothing is inferred.
 */

function place(loc: string): string {
  const m = loc.match(/^(.*?):(\d+)$/);
  return m ? `${m[1]}, line ${m[2]}` : loc;
}

function Item({ f }: { f: Finding }) {
  const kind = kindOf(f);
  const fixed = f.outcome.key === 'merged';
  return (
    <article className="ps-item">
      <header className="ps-item-head">
        <h3>{f.title}</h3>
        <span className="ps-status">{statusWords(f)}</span>
      </header>
      <p className="ps-meta">
        {kind.name}, {riskWord(f.severity).toLowerCase()}. In {place(f.location)}, found by {f.source_tool}.
      </p>
      <p className="ps-verdict">{verdict(f)}</p>
      <p className="ps-risk">
        <span>{fixed ? 'What it could have done: ' : 'If left unfixed: '}</span>
        {kind.risk}
      </p>
      {f.gates.length > 0 && (
        <table className="ps-gates">
          <tbody>
            {f.gates.map((g) => {
              const w = gateWords(g, f);
              return (
                <tr key={g.key}>
                  <th scope="row">{w.name}</th>
                  <td>{w.result}</td>
                </tr>
              );
            })}
            <tr>
              <th scope="row">Merge</th>
              <td>{f.approvals[0] ? `done by ${f.approvals[0].approver}` : 'your call, on GitHub'}</td>
            </tr>
          </tbody>
        </table>
      )}
      {f.pull_request && <p className="ps-pr">Pull request: {f.pull_request.url}</p>}
    </article>
  );
}

export function PrintSummary({ view }: { view: AssessmentView }) {
  const chain = view.integrity;
  const ordered = inQueueOrder(view.findings);
  const needs = ordered.filter((f) => f.outcome.needs_you);
  const rest = ordered.filter((f) => !f.outcome.needs_you);
  return (
    <section className="print-summary">
      <header className="ps-head">
        <p className="ps-kicker">AUTOSP security summary</p>
        <h1>{view.assessment.project}</h1>
        <p className="ps-sub">
          Assessment {view.assessment.id}, run {day(view.assessment.created_at)}. Printed {day(new Date().toISOString())}.
        </p>
      </header>

      <div className="ps-lead">
        <h2>{headline(view)}</h2>
        <p>{summaryLine(view)}.</p>
        <p>
          {chain.chain_ok === true
            ? `The audit record is intact: ${chain.chain_rows ?? 0} entries, each linked to the one before.`
            : chain.chain_ok === false
              ? `The audit record is broken at entry ${chain.broken_at_seq ?? '?'}. Treat these results with care.`
              : 'The audit record could not be checked for this assessment.'}
        </p>
      </div>

      {view.limitations.length > 0 && (
        <div className="ps-limits">
          <h2>What this does not cover</h2>
          <ul>{view.limitations.map((l) => <li key={l}>{l}</li>)}</ul>
        </div>
      )}

      {needs.length > 0 && (
        <>
          <h2 className="ps-section">Needs you ({needs.length})</h2>
          {needs.map((f) => <Item key={f.id} f={f} />)}
        </>
      )}
      {rest.length > 0 && (
        <>
          <h2 className="ps-section">Everything else ({rest.length})</h2>
          {rest.map((f) => <Item key={f.id} f={f} />)}
        </>
      )}

      <footer className="ps-foot">
        Read-only summary from the AUTOSP dashboard. Fixes are merged on GitHub, not from this page.
      </footer>
    </section>
  );
}
