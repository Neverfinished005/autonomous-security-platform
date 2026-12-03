import type { Finding } from '../api';
import { searchHints, type Hint } from '../plain';

/*
 * What to search for, for someone who does not know the security terms. Shown while the search is open:
 * every option in this assessment, grouped by status, kind of problem and risk, each with one line on
 * what it means and how many findings it covers. Picking one searches for it.
 */
export function SearchHints({ findings, query, onPick, id }: { findings: Finding[]; query: string; onPick: (label: string) => void; id?: string }) {
  const hints = searchHints(findings, query);
  if (!hints.length) return null;
  const groups: Hint['group'][] = ['Status', 'Problem', 'Risk'];
  const title: Record<Hint['group'], string> = { Status: 'By status', Problem: 'By kind of problem', Risk: 'By risk' };
  return (
    <div className="hints" id={id} aria-label={query.trim() ? 'Matching suggestions' : 'Try searching for'}>
      {!query.trim() && <p className="hints-lead">Try searching for</p>}
      {groups.map((g) => {
        const list = hints.filter((h) => h.group === g);
        if (!list.length) return null;
        return (
          <div className="hints-group" key={g}>
            <p className="hints-head">{title[g]}</p>
            <ul>
              {list.map((h) => (
                <li key={h.label}>
                  {/* mousedown would blur the field first and close the panel before the click lands */}
                  <button type="button" className="hint tap" onMouseDown={(e) => e.preventDefault()} onClick={() => onPick(h.label)}>
                    <span className="hint-text">
                      <span className="hint-label">{h.label}</span>
                      <span className="hint-sub">{h.hint}</span>
                    </span>
                    <span className="hint-count tabular" aria-label={`${h.count} finding${h.count === 1 ? '' : 's'}`}>{h.count}</span>
                  </button>
                </li>
              ))}
            </ul>
          </div>
        );
      })}
    </div>
  );
}
