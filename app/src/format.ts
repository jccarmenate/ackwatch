import { lang } from "./i18n";

export const UNKNOWN = "—";
const UNITS = ["B", "KB", "MB", "GB", "TB"];

export function number(n: number, digits = 0): string {
  return n.toLocaleString(lang(), { maximumFractionDigits: digits });
}

export function bytes(n: number | null): string {
  if (n === null) return UNKNOWN;
  if (n === 0) return "0";
  const unit = Math.min(Math.floor(Math.log2(n) / 10), UNITS.length - 1);
  const value = n / 1024 ** unit;
  return `${number(value, value < 100 ? 1 : 0)} ${UNITS[unit]}`;
}

export function rate(bytesPerSecond: number | null): string {
  return bytesPerSecond ? `${bytes(bytesPerSecond)}/s` : bytes(bytesPerSecond);
}

export function age(fromMs: number, nowMs: number): string {
  const seconds = Math.max(0, Math.floor((nowMs - fromMs) / 1_000));
  if (seconds < 60) return `${seconds} s`;
  if (seconds < 3_600) return `${Math.floor(seconds / 60)} min`;
  if (seconds < 86_400) return `${Math.floor(seconds / 3_600)} h`;
  return `${Math.floor(seconds / 86_400)} d`;
}
