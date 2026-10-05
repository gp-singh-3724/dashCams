"use client";

import { useRef } from "react";
import type { FrameField } from "@/lib/api";
import type { WireSpan } from "@/lib/hex";
import { focusRovingItem, rovingTarget } from "@/lib/roving";

export type FieldTraceProps = {
  fields: readonly FrameField[];
  /** Wire range per field, null when the field claims bytes the frame lacks. */
  spans: readonly (WireSpan | null)[];
  /** Indices to light up — several, when the operator is pointing at a byte. */
  highlighted: ReadonlySet<number>;
  selected: number | null;
  /** Index of the credential field currently revealed, if any. */
  revealed: number | null;
  onSelect: (index: number) => void;
  onHover: (index: number | null) => void;
};

const MASK = "••••••••";

/**
 * The decoder's field trace, in wire order.
 *
 * Wire order rather than alphabetical or grouped: the trace is read alongside
 * the dump, and a row whose offset jumps backwards or skips a gap is itself the
 * finding. Sorting it would hide that.
 */
export function FieldTrace({
  fields,
  spans,
  highlighted,
  selected,
  revealed,
  onSelect,
  onHover,
}: FieldTraceProps) {
  const listRef = useRef<HTMLDivElement>(null);

  if (fields.length === 0) {
    return (
      <div className="empty">
        No field trace. The decoder produced no fields for this frame — for a
        frame that failed to decode this is expected, and the hex dump above is
        the whole of the evidence.
      </div>
    );
  }

  const cursor = selected ?? 0;

  const onKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const next = rovingTarget(e, cursor, { count: fields.length });
    if (next === null) return;
    e.preventDefault();
    onSelect(next);
    focusRovingItem(listRef.current, next);
  };

  return (
    <div
      className="listbox trace"
      ref={listRef}
      role="listbox"
      aria-label="Field trace"
      onKeyDown={onKeyDown}
      onMouseLeave={() => onHover(null)}
    >
      <div className="opt head" aria-hidden="true">
        <span>field</span>
        <span className="num">off</span>
        <span className="num">len</span>
        <span>type</span>
        <span>value</span>
      </div>
      {fields.map((f, i) => {
        const span = spans[i] ?? null;
        const orphan = span === null;
        const hidden = f.sensitive && revealed !== i;
        return (
          <div
            key={`${f.name}-${f.offset}-${i}`}
            className={[
              "opt",
              highlighted.has(i) ? "hot" : "",
              orphan ? "orphan" : "",
            ]
              .filter(Boolean)
              .join(" ")}
            role="option"
            aria-selected={selected === i}
            data-roving={i}
            tabIndex={i === cursor ? 0 : -1}
            onFocus={() => onSelect(i)}
            onClick={() => onSelect(i)}
            onMouseEnter={() => onHover(i)}
          >
            <span className="name">
              {f.sensitive && (
                <span className="lock" title="Credential field">
                  ⚿{" "}
                </span>
              )}
              {f.name}
            </span>
            <span className="num">{f.offset}</span>
            <span className="num">{f.length}</span>
            <span className="muted">{f.type}</span>
            <span className={hidden ? "muted" : "val"}>
              {hidden ? MASK : f.value}
            </span>
            {/* An offset past the end of the frame cannot be highlighted, and
                saying so is more useful than lighting up nothing: it means the
                decoder read past what the device sent. */}
            {orphan && (
              <span className="bad orphan-note">
                offset {f.offset}+{f.length} is outside this frame
              </span>
            )}
          </div>
        );
      })}
    </div>
  );
}
