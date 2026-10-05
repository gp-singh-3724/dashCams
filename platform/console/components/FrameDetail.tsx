"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { CapturedFrame } from "@/lib/api";
import {
  msgIdLabel,
  parseFrameBytes,
  spanIndices,
  wireSpanFor,
  type FrameBytes,
  type WireSpan,
} from "@/lib/hex";
import { focusRovingItem, rovingTarget } from "@/lib/roving";
import { CredentialReveal } from "@/components/CredentialReveal";
import { FieldTrace } from "@/components/FieldTrace";
import { HexDump } from "@/components/HexDump";

/**
 * What the operator is currently pointing at. Everything else on this panel —
 * which bytes glow, which trace rows glow — is derived from it, so there is one
 * place where "what is highlighted" is decided and no chance of the dump and
 * the trace disagreeing about it.
 */
type Anchor =
  | { readonly kind: "field"; readonly index: number }
  | { readonly kind: "finding"; readonly index: number }
  | { readonly kind: "byte"; readonly wireIndex: number };

export function FrameDetail({
  frame,
  onRequestReveal,
  revealError,
}: {
  frame: CapturedFrame;
  /**
   * Asks the gateway for this frame with its credential unredacted. The value
   * cannot be recovered on the client — it never arrived — so a reveal is a
   * round trip that the gateway records, and it can be refused.
   */
  onRequestReveal?: () => void;
  /** Why the last reveal was refused, if it was. */
  revealError?: string;
}) {
  const [selected, setSelected] = useState<Anchor | null>(null);
  const [hover, setHover] = useState<Anchor | null>(null);
  const [cursor, setCursor] = useState(0);
  const [revealed, setRevealed] = useState<number | null>(null);
  const findingsRef = useRef<HTMLDivElement>(null);

  // Every one of these is an index into *this* frame. Carrying them across a
  // frame change would light up unrelated bytes, and carrying a revealed
  // credential across would silently un-redact a frame nobody consented to.
  useEffect(() => {
    setSelected(null);
    setHover(null);
    setCursor(0);
    setRevealed(null);
  }, [frame.seq]);

  const bytes = useMemo(() => parseFrameBytes(frame.hex), [frame.hex]);

  const fieldSpans = useMemo<(WireSpan | null)[]>(
    () =>
      bytes === null
        ? frame.fields.map(() => null)
        : frame.fields.map((f) => wireSpanFor(bytes, f.offset, f.length)),
    [bytes, frame.fields],
  );

  // A finding names a byte, not a run, so it anchors one payload byte — which
  // may still be two wire bytes if that byte was escaped.
  const findingSpans = useMemo<(WireSpan | null)[]>(
    () =>
      bytes === null
        ? frame.findings.map(() => null)
        : frame.findings.map((f) => wireSpanFor(bytes, f.offset, 1)),
    [bytes, frame.findings],
  );

  const findingBytes = useMemo(
    () => new Set(findingSpans.flatMap(spanIndices)),
    [findingSpans],
  );

  const maskedBytes = useMemo(() => {
    // Two sources, unioned. The parser's set is what the gateway actually
    // withheld — ground truth, since the server decides what a credential is.
    // The field-span set is what this tab is currently choosing to hide, which
    // is how a reveal un-hides one field without a round trip.
    const out = new Set<number>(bytes?.masked ?? []);
    frame.fields.forEach((f, i) => {
      if (!f.sensitive || revealed === i) return;
      for (const w of spanIndices(fieldSpans[i] ?? null)) out.add(w);
    });
    // A revealed field's bytes came back unmasked from the server, so nothing
    // in the parser set covers them; but if the server still withheld them,
    // honour that over this tab's intent.
    return out;
  }, [bytes, frame.fields, fieldSpans, revealed]);

  const rangeOf = useCallback(
    (anchor: Anchor | null): WireSpan | null => {
      if (anchor === null || bytes === null) return null;
      switch (anchor.kind) {
        case "field":
          return fieldSpans[anchor.index] ?? null;
        case "finding":
          return findingSpans[anchor.index] ?? null;
        case "byte": {
          // Pointing at either half of an escape pair highlights both, because
          // `7d 02` is one payload byte and showing only half of it would
          // misrepresent what the device sent.
          const payloadOffset = bytes.payloadOf[anchor.wireIndex] ?? -1;
          if (payloadOffset < 0) {
            return [anchor.wireIndex, anchor.wireIndex + 1];
          }
          return bytes.spans[payloadOffset] ?? null;
        }
      }
    },
    [bytes, fieldSpans, findingSpans],
  );

  const activeAnchor = hover ?? selected;
  const activeRange = rangeOf(activeAnchor);
  const selectedRange = rangeOf(selected);

  const highlightedFields = useMemo(() => {
    const out = new Set<number>();
    if (activeAnchor === null) return out;
    if (activeAnchor.kind === "field") {
      out.add(activeAnchor.index);
      return out;
    }
    if (activeRange === null) return out;
    // Coming from the dump or from a finding, every field whose span covers
    // that byte lights up — plural on purpose. The body-properties word alone
    // carries four fields (length, encryption, subpackage, version flag) at one
    // offset, and showing only the first would hide three of them.
    fieldSpans.forEach((span, i) => {
      if (span !== null && span[0] < activeRange[1] && activeRange[0] < span[1]) {
        out.add(i);
      }
    });
    return out;
  }, [activeAnchor, activeRange, fieldSpans]);

  const selectedField =
    selected !== null && selected.kind === "field" ? selected.index : null;

  const onByteCursor = useCallback((wireIndex: number) => {
    setCursor(wireIndex);
    setSelected({ kind: "byte", wireIndex });
  }, []);

  const onByteHover = useCallback((wireIndex: number | null) => {
    setHover(wireIndex === null ? null : { kind: "byte", wireIndex });
  }, []);

  const onFieldSelect = useCallback((index: number) => {
    setSelected({ kind: "field", index });
  }, []);

  const onFieldHover = useCallback((index: number | null) => {
    setHover(index === null ? null : { kind: "field", index });
  }, []);

  const findingCursor =
    selected !== null && selected.kind === "finding" ? selected.index : 0;

  const onFindingKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const next = rovingTarget(e, findingCursor, {
      count: frame.findings.length,
    });
    if (next === null) return;
    e.preventDefault();
    setSelected({ kind: "finding", index: next });
    focusRovingItem(findingsRef.current, next);
  };

  return (
    <div className="detail">
      <FrameHeader frame={frame} bytes={bytes} />

      {frame.decodeError !== "" && (
        <div className="err decode-error">
          <strong>decode failed:</strong> {frame.decodeError}
        </div>
      )}

      <section>
        <h3>
          Bytes on the wire
          <span className="muted hint">
            offsets in the dump are wire positions; trace offsets are positions
            in the unescaped payload, where 0 is the message-id high byte
          </span>
        </h3>
        {bytes === null ? (
          <div className="err">
            The captured hex for this frame is not valid hex, so it cannot be
            dumped. The capture itself is damaged — the frame is still listed so
            the gap is visible rather than silently missing.
          </div>
        ) : bytes.wire.length === 0 ? (
          <div className="empty">This frame was captured with no bytes.</div>
        ) : (
          <>
            <HexDump
              bytes={bytes}
              active={activeRange}
              selected={selectedRange}
              findings={findingBytes}
              masked={maskedBytes}
              cursor={cursor}
              onCursor={onByteCursor}
              onHover={onByteHover}
            />
            {bytes.truncated && (
              <p className="warn note">
                The capture ends on half a byte — the frame was truncated before
                it was recorded.
              </p>
            )}
            {bytes.escapeViolations.size > 0 && (
              <p className="bad note">
                {bytes.escapeViolations.size} stray 7d escape
                {bytes.escapeViolations.size === 1 ? "" : "s"} — a 7d not
                followed by 01 or 02 cannot be unescaped, so every payload offset
                after it is a guess.
              </p>
            )}
          </>
        )}
      </section>

      <section>
        <h3>Field trace</h3>
        <FieldTrace
          fields={frame.fields}
          spans={fieldSpans}
          highlighted={highlightedFields}
          selected={selectedField}
          revealed={revealed}
          onSelect={onFieldSelect}
          onHover={onFieldHover}
        />
        <CredentialReveal
          key={frame.seq}
          fields={frame.fields}
          revealed={revealed}
          onReveal={(index) => {
            if (index !== null) onRequestReveal?.();
            setRevealed(index);
          }}
        />
        {revealError && (
          <p className="note warn" role="status">
            {revealError}
          </p>
        )}
      </section>

      {frame.findings.length > 0 && (
        <section>
          <h3>Findings</h3>
          <div
            className="listbox findings"
            ref={findingsRef}
            role="listbox"
            aria-label="Findings on this frame"
            onKeyDown={onFindingKeyDown}
            onMouseLeave={() => setHover(null)}
          >
            {frame.findings.map((f, i) => (
              <div
                key={`${f.key}-${f.offset}-${i}`}
                className={`opt finding${
                  findingSpans[i] === null ? " orphan" : ""
                }`}
                role="option"
                aria-selected={
                  selected?.kind === "finding" && selected.index === i
                }
                data-roving={i}
                tabIndex={i === findingCursor ? 0 : -1}
                onFocus={() => setSelected({ kind: "finding", index: i })}
                onClick={() => setSelected({ kind: "finding", index: i })}
                onMouseEnter={() => setHover({ kind: "finding", index: i })}
              >
                <span className="num">@{f.offset}</span>
                <span className="warn">{f.key}</span>
                <span className="muted">{f.detail}</span>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

function FrameHeader({
  frame,
  bytes,
}: {
  frame: CapturedFrame;
  bytes: FrameBytes | null;
}) {
  return (
    <dl className="meta">
      <Meta k="message">
        {frame.msgName || <span className="warn">unnamed</span>}{" "}
        <span className="muted">{msgIdLabel(frame.msgId)}</span>
      </Meta>
      <Meta k="direction">
        {frame.direction === "out" ? "↑ to device" : "↓ from device"}
      </Meta>
      <Meta k="serial">{frame.serial}</Meta>
      <Meta k="terminal">{frame.terminalId || "—"}</Meta>
      <Meta k="edition">{frame.version || "—"}</Meta>
      <Meta k="length">
        {frame.lengthBytes} B reported
        {bytes !== null && (
          <span className="muted">
            {" "}
            · {bytes.wire.length} wire · {bytes.spans.length} payload
          </span>
        )}
      </Meta>
      <Meta k="captured at">{frame.at || "—"}</Meta>
      <Meta k="session">{frame.sessionId || "—"}</Meta>
      <Meta k="capture seq">{frame.seq}</Meta>
    </dl>
  );
}

function Meta({ k, children }: { k: string; children: React.ReactNode }) {
  return (
    <div className="meta-item">
      <dt>{k}</dt>
      <dd>{children}</dd>
    </div>
  );
}
