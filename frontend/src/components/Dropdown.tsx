import { useEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Check, ChevronDown, Search } from "lucide-react";
import { cn } from "../lib/format";
import { usePopoverPosition } from "../lib/popover";

export type DropdownOption<T extends string> = {
  value: T;
  label: ReactNode;
  /** Plain text used for filtering and the trigger when label is not a string. */
  text?: string;
  description?: string;
  icon?: ReactNode;
};

/**
 * Styled replacement for <select>: popover list with keyboard navigation,
 * optional search and descriptions.
 */
export default function Dropdown<T extends string>({
  value,
  onChange,
  options,
  icon,
  prefix,
  placeholder = "Select…",
  searchable,
  full,
  align = "left",
  className,
  menuWidth,
  trigger,
  triggerShape = "rounded-full",
}: {
  value: T;
  onChange: (v: T) => void;
  options: DropdownOption<T>[];
  icon?: ReactNode;
  /** Muted label shown before the value, e.g. "Sort:" */
  prefix?: string;
  placeholder?: string;
  searchable?: boolean;
  /** Stretch to the container width (forms). */
  full?: boolean;
  align?: "left" | "right";
  className?: string;
  menuWidth?: string;
  /** Custom trigger content (e.g. an avatar) instead of the default select box. */
  trigger?: ReactNode;
  /** Corner radius of the custom trigger's focus and hover ring; matches the trigger's own shape. */
  triggerShape?: "rounded-full" | "rounded-md";
}) {
  const [open, setOpen] = useState(false);
  const [filter, setFilter] = useState("");
  const [active, setActive] = useState(0);
  const ref = useRef<HTMLDivElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const showSearch = searchable ?? options.length > 8;

  const selected = options.find((o) => o.value === value);
  const shown = useMemo(() => {
    const f = filter.toLowerCase();
    if (!f) return options;
    return options.filter((o) => (o.text ?? (typeof o.label === "string" ? o.label : String(o.value))).toLowerCase().includes(f));
  }, [options, filter]);

  useEffect(() => {
    if (!open) return;
    setFilter("");
    setActive(Math.max(0, options.findIndex((o) => o.value === value)));
    const close = (e: MouseEvent) => {
      const t = e.target as Node;
      if (!ref.current?.contains(t) && !menuRef.current?.contains(t)) setOpen(false);
    };
    window.addEventListener("mousedown", close);
    requestAnimationFrame(() => (showSearch ? searchRef.current?.focus() : listRef.current?.focus()));
    return () => window.removeEventListener("mousedown", close);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const pos = usePopoverPosition(open, ref, menuRef, { align, full, deps: [shown.length] });

  useEffect(() => {
    listRef.current?.querySelector(`[data-idx="${active}"]`)?.scrollIntoView({ block: "nearest" });
  }, [active]);

  function pick(o: DropdownOption<T>) {
    onChange(o.value);
    setOpen(false);
  }

  function onKey(e: KeyboardEvent) {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActive((a) => Math.min(a + 1, shown.length - 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActive((a) => Math.max(a - 1, 0));
    } else if (e.key === "Enter") {
      e.preventDefault();
      if (shown[active]) pick(shown[active]);
    } else if (e.key === "Escape") {
      setOpen(false);
    }
  }

  return (
    <div ref={ref} className={cn("relative", full ? "w-full" : "inline-block", className)}>
      <button
        type="button"
        onClick={() => setOpen(!open)}
        onKeyDown={(e) => {
          if (!open && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
            e.preventDefault();
            setOpen(true);
          }
        }}
        className={
          trigger
            ? cn("flex items-center transition cursor-pointer", triggerShape, open ? "ring-3 ring-primary/25" : "hover:ring-3 hover:ring-line")
            : cn(
                "flex h-9 items-center gap-2 rounded-lg border bg-surface px-3 text-sm transition cursor-pointer",
                open ? "border-primary ring-3 ring-primary/15" : "border-line hover:border-faint/60",
                full && "w-full",
              )
        }
      >
        {trigger ?? (
          <>
            {icon && <span className="text-muted">{icon}</span>}
            {selected?.icon}
            {prefix && <span className="text-muted">{prefix}</span>}
            <span className={cn("truncate text-left", full && "flex-1", !selected && "text-faint")}>{selected ? selected.label : placeholder}</span>
            <ChevronDown className={cn("size-4 shrink-0 text-faint transition-transform", open && "rotate-180")} />
          </>
        )}
      </button>
      {open &&
        createPortal(
          <div
            ref={menuRef}
            style={pos}
            className={cn("z-50 overflow-hidden rounded-xl border border-line bg-surface shadow-xl shadow-black/10", !full && (menuWidth ?? "w-max max-w-80"))}
            onKeyDown={onKey}
          >
            {showSearch && (
              <div className="relative border-b border-line">
                <Search className="pointer-events-none absolute left-3 top-1/2 size-3.5 -translate-y-1/2 text-faint" />
                <input
                  ref={searchRef}
                  value={filter}
                  onChange={(e) => {
                    setFilter(e.target.value);
                    setActive(0);
                  }}
                  placeholder="Filter…"
                  className="h-9 w-full bg-transparent pl-8 pr-3 text-sm outline-none placeholder:text-faint"
                />
              </div>
            )}
            <div ref={listRef} tabIndex={-1} className="max-h-72 overflow-y-auto p-1 outline-none scrollbar-thin">
              {shown.length === 0 && <div className="px-2.5 py-2 text-sm text-faint">No matches</div>}
              {shown.map((o, i) => {
                const isSel = o.value === value;
                return (
                  <button
                    type="button"
                    key={o.value}
                    data-idx={i}
                    onMouseEnter={() => setActive(i)}
                    onClick={() => pick(o)}
                    className={cn("flex w-full items-start gap-2.5 rounded-lg px-2.5 py-1.5 text-left text-sm cursor-pointer", i === active && "bg-surface-2")}
                  >
                    {o.icon && <span className="mt-0.5 shrink-0">{o.icon}</span>}
                    <span className="min-w-0 flex-1">
                      <span className={cn("block truncate", isSel && "font-medium text-fg")}>{o.label}</span>
                      {o.description && <span className="mt-0.5 block text-xs leading-snug text-muted">{o.description}</span>}
                    </span>
                    <Check className={cn("mt-0.5 size-4 shrink-0 text-primary", !isSel && "invisible")} />
                  </button>
                );
              })}
            </div>
          </div>,
          document.body,
        )}
    </div>
  );
}
