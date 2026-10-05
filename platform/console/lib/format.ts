// Display helpers.

export function relativeTime(iso: string, now = Date.now()): string {
  const delta = (now - new Date(iso).getTime()) / 1000;
  if (!Number.isFinite(delta)) return "—";
  if (delta < 1) return "now";
  if (delta < 60) return `${Math.floor(delta)}s ago`;
  if (delta < 3600) return `${Math.floor(delta / 60)}m ago`;
  if (delta < 86400) return `${Math.floor(delta / 3600)}h ago`;
  return `${Math.floor(delta / 86400)}d ago`;
}

export function coord(v: number | undefined): string {
  return v === undefined ? "—" : v.toFixed(6);
}

/**
 * Renders a device clock offset.
 *
 * This is worth its own formatter because it is the platform's most consequential
 * silent failure: the protocol carries no timezone, vendor firmware defaults to
 * Beijing time, and a fleet in India is 2.5 hours away from that. A wrong device
 * profile does not error — it just shifts every trip and every alarm.
 */
export function skew(seconds: number): { text: string; alarming: boolean } {
  const abs = Math.abs(seconds);
  if (abs < 5) return { text: "in sync", alarming: false };
  if (abs < 120) return { text: `${seconds.toFixed(0)}s`, alarming: false };
  const hours = seconds / 3600;
  return { text: `${hours.toFixed(1)}h`, alarming: abs > 600 };
}

/**
 * Renders a capture timestamp as a wall clock, UTC, to microseconds.
 *
 * A packet list is read for spacing, not for dates: "these two frames are 400µs
 * apart" is how a retransmit or a stuck keepalive announces itself, and "3s ago"
 * cannot say that. UTC rather than local because it is what the gateway logs and
 * what the capture will be compared against.
 *
 * The sub-millisecond digits are taken from the string rather than the Date,
 * which truncates to milliseconds — and sub-millisecond spacing is exactly what
 * this formatter exists to show.
 */
export function captureTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const mm = String(d.getUTCMinutes()).padStart(2, "0");
  const ss = String(d.getUTCSeconds()).padStart(2, "0");
  const frac = /\.(\d+)/.exec(iso)?.[1] ?? "";
  return `${hh}:${mm}:${ss}.${(frac + "000000").slice(0, 6)}`;
}
