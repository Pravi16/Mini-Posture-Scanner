export const formatScore = (score: number | null) => (score === null ? "N/A" : score.toFixed(1));

export const formatStart = (iso: string) => new Date(iso).toLocaleString(); // viewer's time zone

export function formatDuration(start: string, end: string | null): string {
  if (!end) return "running…";
  const seconds = (new Date(end).getTime() - new Date(start).getTime()) / 1000;
  return Number.isFinite(seconds) ? `${seconds.toFixed(1)} s` : "—";
}
