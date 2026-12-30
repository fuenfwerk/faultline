import { useLayoutEffect, useState, type CSSProperties, type RefObject } from "react";

/**
 * Fixed-position style for a popover rendered in a portal on <body>, so
 * containers with overflow-hidden (cards, tables) cannot clip it. Opens
 * upwards when there is not enough room below the trigger and follows the
 * trigger on scroll and resize. `x` replaces the trigger's left edge, e.g. to
 * open next to the pointer on a wide trigger.
 */
export function usePopoverPosition(
  open: boolean,
  triggerRef: RefObject<HTMLElement | null>,
  menuRef: RefObject<HTMLElement | null>,
  { align = "left", full = false, x, deps = [] }: { align?: "left" | "right"; full?: boolean; x?: number; deps?: unknown[] } = {},
): CSSProperties {
  const [style, setStyle] = useState<CSSProperties>({ position: "fixed", visibility: "hidden" });

  useLayoutEffect(() => {
    if (!open) {
      setStyle({ position: "fixed", visibility: "hidden" });
      return;
    }
    const place = () => {
      const t = triggerRef.current?.getBoundingClientRect();
      const m = menuRef.current;
      if (!t || !m) return;
      const gap = 6;
      const below = window.innerHeight - t.bottom - gap;
      const up = below < m.offsetHeight && t.top - gap > below;
      const s: CSSProperties = { position: "fixed", minWidth: t.width };
      if (full) s.width = t.width;
      if (up) s.bottom = window.innerHeight - t.top + gap;
      else s.top = t.bottom + gap;
      if (align === "right") s.right = Math.max(8, window.innerWidth - t.right);
      else s.left = Math.max(8, Math.min(x ?? t.left, window.innerWidth - m.offsetWidth - 8));
      setStyle(s);
    };
    place();
    window.addEventListener("resize", place);
    window.addEventListener("scroll", place, true);
    return () => {
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", place, true);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, align, full, x, ...deps]);

  return style;
}
