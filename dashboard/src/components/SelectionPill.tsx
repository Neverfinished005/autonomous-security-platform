import { useEffect, useRef } from 'react';

/*
 * The selection indicator: one soft pill behind the selected item that glides to the next selection.
 * The glide is a CSS transform transition on the dashboard's one easing curve, so the browser runs it off the main thread and picks up from
 * wherever the pill is if the selection changes again mid-way (pressing j several times in a row).
 * Travel time grows a little with distance, so a long jump does not feel rushed and a short one is not slow.
 *
 * Render it inside the positioned element that holds the items; items must have that element as offset parent.
 */

interface Props {
  items: string;              // selector for the items, within the host
  active: string;             // selector for the selected item
  shape?: 'row' | 'item' | 'capsule';
}

const BASE_MS = 320;          // a neighbouring item
const PER_ITEM_MS = 40;       // each further item it passes
const MAX_MS = 520;

export function SelectionPill({ items, active, shape = 'row' }: Props) {
  const ref = useRef<HTMLSpanElement>(null);

  useEffect(() => {
    const pill = ref.current, host = pill?.parentElement;
    if (!pill || !host) return undefined;
    host.classList.add('has-pill');
    let at: { x: number; y: number; w: number; h: number } | null = null;

    const place = () => {
      const on = host.querySelector<HTMLElement>(active);
      if (!on || !host.contains(on)) { pill.style.opacity = '0'; at = null; return; }
      const next = { x: on.offsetLeft, y: on.offsetTop, w: on.offsetWidth, h: on.offsetHeight };
      if (at && next.x === at.x && next.y === at.y && next.w === at.w && next.h === at.h) return;
      const first = at === null;
      const steps = first ? 0 : Math.max(Math.abs(next.y - at!.y) / Math.max(1, next.h), Math.abs(next.x - at!.x) / Math.max(1, next.w));
      pill.style.transitionDuration = first ? '0ms' : `${Math.min(MAX_MS, BASE_MS + PER_ITEM_MS * Math.max(0, Math.round(steps) - 1))}ms`;
      pill.style.width = `${next.w}px`;
      pill.style.height = `${next.h}px`;
      pill.style.transform = `translate3d(${next.x}px, ${next.y}px, 0)`;
      pill.style.opacity = '1';
      at = next;
    };

    // React changes the selection and the list; the pill's own style changes are ignored
    const changes = new MutationObserver((records) => { if (records.some((r) => r.target !== pill)) place(); });
    changes.observe(host, { subtree: true, childList: true, attributes: true, attributeFilter: ['class'] });
    const sizes = new ResizeObserver(() => { at = null; place(); });
    sizes.observe(host);
    place();

    return () => { changes.disconnect(); sizes.disconnect(); host.classList.remove('has-pill'); };
  }, [items, active]);

  return <span ref={ref} className={`sel-pill is-${shape}`} aria-hidden="true" />;
}
