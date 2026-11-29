import type { ReactNode } from "react";
import { Logo } from "../components/Layout";

export default function AuthShell({ title, subtitle, children }: { title: string; subtitle?: string; children: ReactNode }) {
  return (
    <div className="flex min-h-full items-center justify-center px-4 py-12">
      <div className="w-full max-w-sm">
        <div className="mb-8 flex items-center gap-2 text-[15px] font-semibold tracking-tight">
          <Logo className="size-6" />
          Faultline
        </div>
        <div className="mb-6">
          <h1 className="text-2xl font-medium tracking-tight">{title}</h1>
          {subtitle && <p className="mt-1.5 text-sm text-muted">{subtitle}</p>}
        </div>
        <div className="rounded-2xl border border-line bg-surface p-6">{children}</div>
      </div>
    </div>
  );
}
