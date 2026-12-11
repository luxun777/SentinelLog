import { cn } from "@/lib/utils";

const SEVERITY_STYLES: Record<string, string> = {
  Critical: "bg-red-500/15 text-red-400 border-red-500/30",
  High: "bg-orange-500/15 text-orange-400 border-orange-500/30",
  Medium: "bg-yellow-500/15 text-yellow-300 border-yellow-500/30",
  Low: "bg-sky-500/15 text-sky-400 border-sky-500/30",
};

const STATUS_STYLES: Record<string, string> = {
  New: "bg-cyan-500/15 text-[#22D3EE] border-cyan-500/30",
  Investigating: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  Resolved: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
  "False Positive": "bg-slate-600/20 text-slate-300 border-slate-600/40",
  success: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
  failure: "bg-red-500/15 text-red-400 border-red-500/30",
  unknown: "bg-slate-600/20 text-slate-300 border-slate-600/40",
  active: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
  stopped: "bg-slate-600/20 text-slate-300 border-slate-600/40",
  error: "bg-red-500/15 text-red-400 border-red-500/30",
  completed: "bg-emerald-500/15 text-emerald-400 border-emerald-500/30",
  completed_with_errors: "bg-yellow-500/15 text-yellow-300 border-yellow-500/30",
  processing: "bg-cyan-500/15 text-[#22D3EE] border-cyan-500/30",
  failed: "bg-red-500/15 text-red-400 border-red-500/30",
};

export function Badge({
  value,
  variant = "status",
  className,
}: {
  value: string;
  variant?: "severity" | "status" | "neutral";
  className?: string;
}) {
  let style = "bg-slate-800 text-slate-300 border-slate-700";
  if (variant === "severity") {
    style = SEVERITY_STYLES[value] || style;
  } else if (variant === "status") {
    style = STATUS_STYLES[value] || style;
  }

  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium",
        style,
        className
      )}
    >
      {value}
    </span>
  );
}
