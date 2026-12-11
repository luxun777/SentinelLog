import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatUtcOrLocal(isoString: string | null | undefined, timeZone = "UTC"): string {
  if (!isoString) return "—";
  // Ensure ISO strings without an explicit offset/Z are interpreted as UTC rather than browser-local time
  const normalized =
    /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}/.test(isoString) &&
    !isoString.endsWith("Z") &&
    !/[+-]\d{2}:?\d{2}$/.test(isoString)
      ? `${isoString.replace(" ", "T")}Z`
      : isoString;
  const date = new Date(normalized);
  if (Number.isNaN(date.getTime())) return isoString;
  try {
    return new Intl.DateTimeFormat("en-US", {
      timeZone,
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    }).format(date);
  } catch {
    return date.toISOString();
  }
}

export function toIsoOrUndefined(value: string | null | undefined): string | undefined {
  if (!value || !value.trim()) return undefined;
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed)) return undefined;
  return new Date(parsed).toISOString();
}
