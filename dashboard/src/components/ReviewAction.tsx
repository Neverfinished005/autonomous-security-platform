import { useState } from 'react';
import { MergeScene } from './MergeScene';

interface Props {
  pr: { url: string; number: number };
  title: string;
}

/**
 * Review the pull request. autosp never merges: the button shows where the fix stands, and the link inside that
 * scene opens GitHub, where a person merges it.
 */
export function ReviewAction({ pr, title }: Props) {
  const [scene, setScene] = useState(false);

  return (
    <div className="review-wrap">
      <button type="button" className="button is-primary tap" aria-haspopup="dialog" onClick={() => setScene(true)}>
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.6} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><circle cx="6" cy="6" r="2.2" /><circle cx="6" cy="18" r="2.2" /><circle cx="18" cy="18" r="2.2" /><path d="M6 8.2v7.6M18 15.8V9.5a3 3 0 0 0-3-3h-4M12.5 4.5L10.5 6.5l2 2" /></svg>
        Review PR #{pr.number}
      </button>
      <span className="review-sub">You merge on GitHub. Nothing merges here</span>
      {scene && <MergeScene kind="ready" number={pr.number} title={title} href={pr.url} onClose={() => setScene(false)} />}
    </div>
  );
}
