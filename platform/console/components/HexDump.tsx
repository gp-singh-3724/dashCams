"use client";

import { useRef } from "react";
import {
  BYTES_PER_ROW,
  asciiOf,
  hex8,
  inSpan,
  offsetLabel,
  type FrameBytes,
  type WireSpan,
} from "@/lib/hex";
import { focusRovingItem, rovingTarget } from "@/lib/roving";

export type HexDumpProps = {
  bytes: FrameBytes;
  /** The range under the cursor or the pointer right now. */
  active: WireSpan | null;
  /** The range of the field the operator actually clicked, kept while hovering elsewhere. */
  selected: WireSpan | null;
  /** Wire indices carrying a finding; marked permanently, not only on hover. */
  findings: ReadonlySet<number>;
  /** Wire indices belonging to an unrevealed credential field. */
  masked: ReadonlySet<number>;
  /** The one byte that holds the tab stop. */
  cursor: number;
  onCursor: (wireIndex: number) => void;
  onHover: (wireIndex: number | null) => void;
};

/**
 * A conventional hex dump: offset column, sixteen bytes a row, hex pane, ASCII
 * pane. The layout is not a style choice — it is the one an engineer can read
 * against Wireshark, `xxd` and the vendor's own tooling without re-orienting.
 *
 * Both panes carry the same per-byte classes, so a highlight coming from either
 * a trace field or a finding lights up in both at once.
 */
export function HexDump({
  bytes,
  active,
  selected,
  findings,
  masked,
  cursor,
  onCursor,
  onHover,
}: HexDumpProps) {
  const gridRef = useRef<HTMLDivElement>(null);
  const total = bytes.wire.length;
  const rows = Math.ceil(total / BYTES_PER_ROW);

  const onKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const next = rovingTarget(e, cursor, {
      count: total,
      columns: BYTES_PER_ROW,
    });
    if (next === null) return;
    e.preventDefault();
    onCursor(next);
    focusRovingItem(gridRef.current, next);
  };

  return (
    <div
      className="hexdump"
      ref={gridRef}
      role="grid"
      aria-label="Frame bytes"
      aria-rowcount={rows}
      onKeyDown={onKeyDown}
      onMouseLeave={() => onHover(null)}
    >
      {Array.from({ length: rows }, (_, row) => {
        const start = row * BYTES_PER_ROW;
        return (
          <div className="hrow" role="row" key={start}>
            <span className="off" role="rowheader">
              {offsetLabel(start)}
            </span>
            <span className="pane" role="presentation">
              {Array.from({ length: BYTES_PER_ROW }, (_, col) => {
                const i = start + col;
                const b = bytes.wire[i];
                if (b === undefined) {
                  // The short final row is padded so the ASCII pane stays in
                  // its column; without this the last line slides left and the
                  // dump stops being scannable.
                  return <span className="b pad" key={col} aria-hidden="true" />;
                }
                return (
                  <ByteCell
                    key={col}
                    index={i}
                    text={masked.has(i) ? "··" : hex8(b)}
                    cell="hex"
                    bytes={bytes}
                    active={active}
                    selected={selected}
                    findings={findings}
                    masked={masked}
                    cursor={cursor}
                    onCursor={onCursor}
                    onHover={onHover}
                  />
                );
              })}
            </span>
            <span className="pane ascii" role="presentation">
              {Array.from({ length: BYTES_PER_ROW }, (_, col) => {
                const i = start + col;
                const b = bytes.wire[i];
                if (b === undefined) return null;
                return (
                  <ByteCell
                    key={col}
                    index={i}
                    text={masked.has(i) ? "·" : asciiOf(b)}
                    cell="ascii"
                    bytes={bytes}
                    active={active}
                    selected={selected}
                    findings={findings}
                    masked={masked}
                    cursor={cursor}
                    onCursor={onCursor}
                    onHover={onHover}
                  />
                );
              })}
            </span>
          </div>
        );
      })}
    </div>
  );
}

type ByteCellProps = Omit<HexDumpProps, "bytes"> & {
  index: number;
  text: string;
  cell: "hex" | "ascii";
  bytes: FrameBytes;
};

function ByteCell({
  index,
  text,
  cell,
  bytes,
  active,
  selected,
  findings,
  masked,
  cursor,
  onCursor,
  onHover,
}: ByteCellProps) {
  const payloadOffset = bytes.payloadOf[index] ?? -1;
  const classes = ["b"];
  if (payloadOffset < 0) classes.push("delim");
  if (bytes.escapeViolations.has(index)) classes.push("violation");
  if (findings.has(index)) classes.push("find");
  if (masked.has(index)) classes.push("mask");
  if (inSpan(selected, index)) classes.push("sel");
  if (inSpan(active, index)) classes.push("hl");

  // Only the hex pane takes focus. Two tab stops per byte would double the
  // distance through the widget for no gain: the panes are the same bytes.
  const focusable = cell === "hex";

  // Both coordinate spaces, because the whole point of the dump is relating
  // them: the wire index is where the byte sits in the capture, the payload
  // offset is what the field trace is talking about.
  const location =
    payloadOffset < 0
      ? `wire ${index} · frame delimiter`
      : `wire ${index} · payload offset ${payloadOffset}`;

  return (
    <span
      className={classes.join(" ")}
      role={focusable ? "gridcell" : undefined}
      aria-hidden={focusable ? undefined : true}
      data-roving={focusable ? index : undefined}
      tabIndex={focusable ? (index === cursor ? 0 : -1) : undefined}
      title={location}
      aria-label={focusable ? `${text} · ${location}` : undefined}
      onMouseEnter={() => onHover(index)}
      onFocus={() => onCursor(index)}
      onClick={() => onCursor(index)}
    >
      {text}
    </span>
  );
}
