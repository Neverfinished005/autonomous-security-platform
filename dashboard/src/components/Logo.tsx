/**
 * The autosp mark: an A whose right leg runs on into an S, redrawn as strokes from the brand poster.
 * It takes the text colour, so it stays one flat colour wherever it sits.
 */
export function LogoMark({ size = 24, title }: { size?: number; title?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" fill="none" stroke="currentColor" strokeWidth={4.7} strokeLinejoin="round"
      role={title ? 'img' : undefined} aria-label={title} aria-hidden={title ? undefined : true}>
      <path d="M12.6 53.2 L28.8 14" />
      <path d="M28.4 14.6 C 34 10.4, 45.8 10.6, 50.6 21.4" />
      <path d="M30.3 16.2 L41.2 39.4 C 46.2 50.6, 36 57, 28.6 53.2 C 26 51.8, 24 50.2, 22.4 48.4" />
      <path d="M24.2 37.2 L39.6 37.2" />
    </svg>
  );
}
