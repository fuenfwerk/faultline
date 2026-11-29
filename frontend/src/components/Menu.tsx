import { useEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { cn } from "../lib/format";
import { usePopoverPosition } from "../lib/popover";

export type MenuItem = { label: ReactNode; description?: string; icon?: ReactNode; onClick: () => void; danger?: boolean } | "divider" | { header: string };

/** Action menu (as opposed to Dropdown, which selects a value). */
export default function Menu({ trigger, items, align = "left", width = "w-64" }: { trigger: (open: boolean) => ReactNode; items: MenuItem[]; align?: "left" | "right"; width?: string }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const pos = usePopoverPosition(open, ref, menuRef, { align });
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => {
      const t = e.target as Node;
      if (!ref.current?.contains(t) && !menuRef.current?.contains(t)) setOpen(false);
    };
    const esc = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    window.addEventListener("mousedown", close);
    window.addEventListener("keydown", esc);
    return () => {
      window.removeEventListener("mousedown", close);
      window.removeEventListener("keydown", esc);
    };
  }, [open]);
  return (
    <div ref={ref} className="relative inline-block">
      <div onClick={() => setOpen(!open)}>{trigger(open)}</div>
      {open &&
        createPortal(
          <div ref={menuRef} style={pos} className={cn("z-50 rounded-xl border border-line bg-surface p-1 shadow-xl shadow-black/10", width)}>
            {items.map((it, i) =>
              it === "divider" ? (
                <div key={i} className="my-1 border-t border-line" />
              ) : "header" in it ? (
                <div key={i} className="px-2.5 pt-1.5 pb-1 text-[11px] font-medium uppercase tracking-wide text-faint">
                  {it.header}
                </div>
              ) : (
                <button
                  key={i}
                  type="button"
                  onClick={() => {
                    setOpen(false);
                    it.onClick();
                  }}
                  className={cn(
                    "flex w-full items-start gap-2.5 rounded-lg px-2.5 py-1.5 text-left text-sm hover:bg-surface-2 cursor-pointer",
                    it.danger && "text-danger",
                  )}
                >
                  {it.icon && <span className="mt-0.5 shrink-0 text-muted">{it.icon}</span>}
                  <span className="min-w-0 flex-1">
                    <span className="block">{it.label}</span>
                    {it.description && <span className="block text-xs text-muted">{it.description}</span>}
                  </span>
                </button>
              ),
            )}
          </div>,
          document.body,
        )}
    </div>
  );
}
