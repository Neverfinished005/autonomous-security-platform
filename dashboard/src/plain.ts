import type { Finding, Gate } from './api';

/*
 * Plain language for people who are not security engineers. Every function here works from the recorded
 * evidence only: it rewords what the server stored and never adds a claim the record does not support.
 * The technical term stays available beside each plain one (as a tooltip), so engineers lose nothing.
 */

interface Kind { name: string; risk: string }

/** What the class of bug is called in plain words, and what could happen if it stays. */
const KINDS: { match: RegExp; kind: Kind }[] = [
  { match: /CWE-89\b|sqli/i, kind: { name: 'Database injection', risk: 'An attacker could read or change data in your database by typing crafted text into this input.' } },
  { match: /CWE-79\b|xss/i, kind: { name: 'Script injection', risk: 'An attacker could run their own script in your users’ browsers, for example to take over their sessions.' } },
  { match: /CWE-639\b|CWE-284\b|idor/i, kind: { name: 'Access to other users’ records', risk: 'A signed-in user could open records that belong to someone else by changing an id.' } },
  { match: /CWE-78\b|command/i, kind: { name: 'Command injection', risk: 'An attacker could make your server run commands of their choosing.' } },
  { match: /CWE-22\b|traversal/i, kind: { name: 'File path injection', risk: 'An attacker could read files on your server that were never meant to be served.' } },
  { match: /CWE-918\b|ssrf/i, kind: { name: 'Server-side request forgery', risk: 'An attacker could make your server send requests to internal systems on their behalf.' } },
  { match: /CWE-502\b|deserial/i, kind: { name: 'Unsafe data loading', risk: 'An attacker could send crafted data that runs code when your app loads it.' } },
  { match: /CWE-798\b|secret|credential/i, kind: { name: 'Secret in the code', risk: 'Anyone who can read the code could use this key or password.' } },
  { match: /\bSCA\b|dependency|CVE-/i, kind: { name: 'Outdated package with known flaws', risk: 'A library you depend on has published weaknesses that attackers already know how to use.' } },
];

export function kindOf(f: Finding): Kind {
  const key = `${f.category} ${f.class_name}`;
  return KINDS.find((k) => k.match.test(key))?.kind
    ?? { name: f.class_name || 'Security weakness', risk: 'The scanner flagged this code as a weakness an attacker could use.' };
}

/** Severity as a plain risk level. */
export const riskWord = (severity: string) =>
  ({ critical: 'Critical risk', high: 'High risk', medium: 'Medium risk', low: 'Low risk' } as Record<string, string>)[severity.toLowerCase()] ?? 'Risk not rated';

/** Each gate in plain words: what it is called, what it checks, and its result. */
export function gateWords(g: Gate, f: Finding): { name: string; checks: string; result: string } {
  const v = f.variants;
  const dep = f.profile === 'dependency-upgrade';
  const base = {
    gate1: dep
      ? { name: 'Known flaws', checks: 'Checks the new version against the published list of flaws' }
      : { name: 'Original attack', checks: 'Runs the attack that found the bug again, on the fixed code' },
    gate2: { name: 'Attack variations', checks: v.ran ? `Tries ${v.ran} different versions of the same attack` : 'Tries different versions of the same attack' },
    gate3: dep
      ? { name: 'Your tests', checks: 'Runs your tests on the upgraded version' }
      : { name: 'Side effects', checks: 'Runs your tests, reviews the change and scans again' },
  }[g.key] ?? { name: g.title || g.name, checks: g.name };
  let result: string;
  if (g.key === 'gate2' && v.ran > 0) result = v.result === 'breached' ? `${v.failures} of ${v.ran} got through` : `stopped ${v.ran - v.failures - v.errors} of ${v.ran}`;
  else result = ({ pass: 'passed', fail: 'failed', inconclusive: 'couldn’t tell', 'n/a': 'not needed' } as Record<string, string>)[g.status] ?? g.status;
  return { ...base, result };
}

/** A server detail line such as "diff audit: SQL is still built from strings", as a plain sentence. */
export function plainDetail(d: string): string {
  const s = d.trim();
  let m: RegExpMatchArray | null;
  if ((m = s.match(/^no test imports (\S+)/i))) return `None of your tests use ${m[1]}, so the upgrade could not be checked`;
  if ((m = s.match(/^diff audit: (\d+) files? changed/i))) return `The fix changes ${m[1]} file${m[1] === '1' ? '' : 's'}`;
  if ((m = s.match(/^diff audit: (.+)/i))) return `The change still has a problem: ${m[1]}`;
  if (/^re-scan: the original rule no longer matches/i.test(s)) return 'A fresh scan no longer flags the issue';
  if (/^regression=pass/i.test(s)) return 'Your tests still pass';
  if (/^regression=fail/i.test(s)) return 'Some of your tests fail with the change';
  if ((m = s.match(/^the new pin is unaffected by (\d+) advisor/i))) return `The new version is clear of all ${m[1]} published flaws`;
  if ((m = s.match(/^original: ran=\d+ failures=(\d+)/i))) return m[1] !== '0' ? 'The attack worked on the original code' : 'The attack did not work on the original code';
  if ((m = s.match(/^patched: ran=\d+ failures=(\d+)/i))) return m[1] === '0' ? 'The attack fails on the fixed code' : 'The attack still works on the fixed code';
  if ((m = s.match(/^variants=(\d+) ran=(\d+) failures=(\d+)/i))) return m[3] === '0' ? `All ${m[2]} variations were stopped` : `${m[3]} of ${m[2]} variations got through`;
  if ((m = s.match(/^rule=(.+)/i))) return `Judged by the rule ${m[1]}`;
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** The status shown in the list, in plain words. */
export function statusWords(f: Finding): string {
  const o = f.outcome;
  switch (o.key) {
    case 'review': return 'Fix ready for your review';
    case 'merged': return 'Fixed and merged';
    case 'escalated': return f.variants.result === 'breached' ? 'Fix failed, needs a person' : 'Needs a person to check';
    case 'inconclusive': return 'Couldn’t be reproduced';
    case 'rejected': return 'Fix rejected';
    default: return o.label;
  }
}

/** A server reason, such as "No reproduction (RED did not produce a failing test)", in plain words. */
function plainReason(f: Finding): string {
  const r = f.outcome.reason || '';
  if (/no reproduction|did not produce a failing test/i.test(r)) return 'We couldn’t reproduce the problem, so there was nothing to test a fix against';
  if (/retry budget/i.test(r)) {
    const n = f.job?.attempts ?? 0;
    return n ? `${n} attempt${n === 1 ? '' : 's'} at a fix did not hold` : 'The attempts at a fix did not hold';
  }
  if (/human review/i.test(r)) return 'A person needs to check this before anything changes';
  return r.replace(/\.$/, '');
}

/** One sentence that answers "is this safe, and why". */
export function verdict(f: Finding): string {
  const v = f.variants, o = f.outcome;
  const stopped = v.ran > 0 && v.failures === 0 && v.errors === 0;
  const unsure = f.gates.find((g) => g.status === 'inconclusive');
  switch (o.key) {
    case 'review': return stopped ? `Ready for your review. The fix stopped all ${v.ran} attacks.` : 'Ready for your review. Every check passed.';
    case 'merged': return `Fixed. ${f.approvals[0]?.approver ?? 'A person'} reviewed and merged it.`;
    case 'escalated':
      if (v.result === 'breached') return `Not fixed yet. ${v.failures} of ${v.ran} attacks still got through.`;
      if (unsure) return `Needs your check. ${plainDetail(unsure.details[0] ?? 'One check could not finish')}.`;
      return `Needs your check. ${plainReason(f)}.`;
    case 'inconclusive': return `Couldn’t be tested. ${plainReason(f)}.`;
    default: return f.outcome.reason ? `${o.label}. ${plainReason(f)}.` : `${o.label}.`;
  }
}

/**
 * The verdict without its opening words ("Needs your check.", "Ready for your review."), which repeat the
 * status label shown just above it. A one-sentence verdict is returned whole.
 */
export function verdictDetail(f: Finding): string {
  const v = verdict(f);
  const i = v.indexOf('. ');
  return i > 0 && i < v.length - 2 ? v.slice(i + 2) : v;
}

/** Plain answers for the Why, What changed and Next step tabs, built from the gates and the record. */
export function explainPlain(f: Finding): { why: string; changed: string; next: string } {
  const lines = f.gates.map((g) => {
    const w = gateWords(g, f);
    const said = g.details.map(plainDetail).filter((d) => !/^Judged by the rule/.test(d));
    return `${w.name}: ${w.result}${said.length ? `. ${said.join('. ')}` : ''}.`;
  });
  const why = f.outcome.key === 'inconclusive' ? `${plainReason(f)}. No check could run without it.` : lines.join(' ') || 'No checks are recorded for this finding.';
  const files = f.gates.flatMap((g) => g.details).map((d) => d.match(/^diff audit: (\d+) files? changed/i)).find(Boolean);
  const changed = f.upgrade
    ? `Upgrades ${f.upgrade.package} from ${f.upgrade.from} to ${f.upgrade.to}${f.upgrade.major_jump ? `, ${f.upgrade.major_jump} major versions newer` : ''}.`
    : f.patch_sha256 ? `${files ? `The fix changes ${files[1]} file${files[1] === '1' ? '' : 's'}.` : 'A fix was written.'}${f.pull_request ? ` It is waiting as pull request #${f.pull_request.number} on GitHub.` : ''}`
    : 'Nothing was changed.';
  const next = {
    review: 'Read the change on GitHub and merge it if you agree. AUTOSP never merges for you.',
    merged: 'Nothing to do. A person approved and merged it.',
    inconclusive: 'Reproduce the problem by hand or add a test for it, then run AUTOSP again.',
  }[f.outcome.key as string]
    ?? (f.variants.result === 'breached' ? 'A developer should fix this by hand, starting from the failing test AUTOSP wrote.'
      : f.upgrade ? 'Check that your app still builds and works with the new version, then decide.'
      : 'Look at the evidence, then decide whether to fix it by hand.');
  return { why, changed, next };
}

/** Audit log events in plain words. */
const EVENTS: Record<string, string> = {
  'assessment.ingested': 'Scan results received',
  'finding.saved': 'Finding recorded',
  'red.completed': 'Attack reproduced as a test',
  'blue.completed': 'Fix written',
  'regression.completed': 'Your tests run again',
  'verification.completed': 'Checks finished',
  'pr.opened': 'Pull request opened',
  'pr.recorded': 'Pull request linked',
  'merge.approved': 'Merge approved by a person',
  'finding.closed': 'Finding closed',
  'finding.escalated': 'Handed to a person',
  'upgrade.planned': 'Upgrade planned',
};
export const eventWords = (kind: string) => EVENTS[kind] ?? kind.replace(/[._]/g, ' ').replace(/^./, (c) => c.toUpperCase());

/*
 * Search in the words a non-specialist would type. Each finding is searchable by its title and file, and
 * also by its kind of problem, its risk level and plain status tags ("ready to merge", "fixed"), so a
 * suggestion picked from the list always finds what it promises.
 */
interface Tag { label: string; hint: string; test: (f: Finding) => boolean }
const failed = (f: Finding) => f.outcome.key === 'rejected' || f.outcome.key === 'rolled-back' || (f.outcome.key === 'escalated' && f.variants.result === 'breached');
const STATUS_TAGS: Tag[] = [
  { label: 'Needs you', hint: 'Waiting for a decision or a check by a person', test: (f) => f.outcome.needs_you },
  { label: 'Ready to merge', hint: 'A tested fix is waiting for your approval on GitHub', test: (f) => f.outcome.key === 'review' },
  { label: 'Fix failed', hint: 'The automatic fix did not stop the attack', test: failed },
  { label: 'Needs a check', hint: 'A person should look before anything changes', test: (f) => f.outcome.key === 'escalated' && !failed(f) },
  { label: 'Fixed', hint: 'The fix was approved and merged', test: (f) => f.outcome.key === 'merged' },
  { label: 'Couldn’t reproduce', hint: 'The problem could not be shown, so nothing was changed', test: (f) => f.outcome.key === 'inconclusive' },
];

function searchText(f: Finding): string {
  const tags = STATUS_TAGS.filter((t) => t.test(f)).map((t) => t.label);
  return [f.title, f.location, f.outcome.label, f.category, f.class_name, f.source_tool, kindOf(f).name, statusWords(f), riskWord(f.severity), ...tags]
    .join(' ').toLowerCase().replace(/[’']/g, '');
}

/** True when every word of the query appears somewhere in the finding's searchable text. */
export function matchesQuery(f: Finding, query: string): boolean {
  const words = query.toLowerCase().replace(/[’']/g, '').split(/\s+/).filter(Boolean);
  if (!words.length) return true;
  const text = searchText(f);
  return words.every((w) => text.includes(w));
}

export interface Hint { group: 'Status' | 'Problem' | 'Risk'; label: string; hint: string; count: number }

/** Suggestions built from this assessment only, so each one returns at least one finding. */
export function searchHints(findings: Finding[], query = ''): Hint[] {
  const out: Hint[] = [];
  for (const t of STATUS_TAGS) {
    const n = findings.filter(t.test).length;
    if (n) out.push({ group: 'Status', label: t.label, hint: t.hint, count: n });
  }
  const kinds = new Map<string, Hint>();
  for (const f of findings) {
    const k = kindOf(f);
    const h = kinds.get(k.name) ?? { group: 'Problem' as const, label: k.name, hint: k.risk, count: 0 };
    h.count++; kinds.set(k.name, h);
  }
  out.push(...kinds.values());
  const RISK_HINT: Record<string, string> = {
    'Critical risk': 'Fix first: easy to use and serious if used',
    'High risk': 'Serious if someone uses it',
    'Medium risk': 'Harder to use, or less damage if used',
    'Low risk': 'Minor; worth fixing when convenient',
  };
  for (const level of Object.keys(RISK_HINT)) {
    const n = findings.filter((f) => riskWord(f.severity) === level).length;
    if (n) out.push({ group: 'Risk', label: level, hint: RISK_HINT[level]!, count: n });
  }
  const q = query.trim().toLowerCase().replace(/[’']/g, '');
  if (!q) return out;
  // each typed word must start a word in the label or its line, so "ready" does not match "already"
  const words = q.split(/\s+/).filter(Boolean);
  const starts = (text: string, w: string) => text.split(/[^a-z0-9]+/).some((t) => t.startsWith(w));
  return out.filter((h) => {
    const l = h.label.toLowerCase().replace(/[’']/g, '');
    const all = `${l} ${h.hint.toLowerCase().replace(/[’']/g, '')}`;
    return l !== q && words.every((w) => starts(all, w));
  });
}
