import { useEffect, useState } from 'react';
import { MergeScene } from './MergeScene';

/** Merges already shown in this tab, so the scene plays once on its own and after that only when asked for. */
const seen = new Set<string>();

interface Props {
  findingId: string;
  pr: { url: string; number: number };
  title: string;
  by?: string;
}

/** What a merged finding offers: its pull request, and the merge scene. */
export function MergedAction({ findingId, pr, title, by }: Props) {
  const [scene, setScene] = useState(false);

  useEffect(() => {
    if (!seen.has(findingId)) setScene(true);
  }, [findingId]);

  const close = () => { seen.add(findingId); setScene(false); };

  return (
    <div className="hold-wrap">
      <a className="button tap" href={pr.url} target="_blank" rel="noreferrer noopener">See PR #{pr.number} on GitHub</a>
      <button type="button" className="text-button replay-merge" onClick={() => setScene(true)}>Replay merge</button>
      {scene && <MergeScene kind="merged" number={pr.number} title={title} by={by} onClose={close} />}
    </div>
  );
}
