"use client";

import { useRef } from "react";
import type { CapturedFrame } from "@/lib/api";
import { captureTime } from "@/lib/format";
import { msgIdLabel } from "@/lib/hex";
import { focusRovingItem, rovingTarget } from "@/lib/roving";

export type FrameListProps = {
  frames: readonly CapturedFrame[];
  /** Selection is held by capture sequence, not row index: rows shift as live
   *  frames arrive at the head, and an index would silently follow the shift. */
  selectedSeq: number | null;
  onSelect: (seq: number) => void;
};

export function FrameList({ frames, selectedSeq, onSelect }: FrameListProps) {
  const listRef = useRef<HTMLDivElement>(null);

  const selectedIndex = frames.findIndex((f) => f.seq === selectedSeq);
  const cursor = selectedIndex >= 0 ? selectedIndex : 0;

  const onKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const next = rovingTarget(e, cursor, { count: frames.length });
    if (next === null) return;
    e.preventDefault();
    const frame = frames[next];
    if (frame === undefined) return;
    onSelect(frame.seq);
    focusRovingItem(listRef.current, next);
  };

  return (
    <div
      className="listbox frames"
      ref={listRef}
      role="listbox"
      aria-label="Captured frames, newest first"
      onKeyDown={onKeyDown}
    >
      <div className="opt head" aria-hidden="true">
        <span />
        <span>time utc</span>
        <span>message</span>
        <span className="num">serial</span>
        <span className="num">bytes</span>
      </div>
      {frames.map((f, i) => {
        const broken = f.decodeError !== "";
        return (
          <div
            key={f.seq}
            className={`opt frame${broken ? " broken" : ""}`}
            role="option"
            aria-selected={f.seq === selectedSeq}
            data-roving={i}
            tabIndex={i === cursor ? 0 : -1}
            onFocus={() => onSelect(f.seq)}
            onClick={() => onSelect(f.seq)}
          >
            <span
              className="dir"
              title={
                f.direction === "out" ? "gateway to device" : "device to gateway"
              }
            >
              {f.direction === "out" ? "↑" : "↓"}
            </span>
            <span className="muted">{captureTime(f.at)}</span>
            <span className="msg">
              {broken && (
                <span className="bad" aria-label="decode failed">
                  ✕{" "}
                </span>
              )}
              {f.msgName || <span className="warn">unnamed</span>}{" "}
              <span className="muted">{msgIdLabel(f.msgId)}</span>
              {f.findings.length > 0 && (
                <span
                  className="warn"
                  title={`${f.findings.length} finding${
                    f.findings.length === 1 ? "" : "s"
                  }`}
                >
                  {" "}
                  ▲{f.findings.length}
                </span>
              )}
            </span>
            <span className="num muted">{f.serial}</span>
            <span className="num muted">{f.lengthBytes}</span>
            {/* The reason a frame failed is worth a whole row of its own. A
                decode failure is the highest-value thing on this page and
                making the operator click into it to find out what broke wastes
                the one glance that matters. */}
            {broken && <span className="bad why">{f.decodeError}</span>}
          </div>
        );
      })}
    </div>
  );
}
