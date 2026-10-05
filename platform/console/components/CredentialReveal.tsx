"use client";

import { useEffect, useState } from "react";
import type { FrameField } from "@/lib/api";

/** How long a revealed credential stays on screen before it re-masks itself. */
const REVEAL_SECONDS = 20;

export type CredentialRevealProps = {
  fields: readonly FrameField[];
  /** Index of the field currently revealed, or null. */
  revealed: number | null;
  onReveal: (index: number | null) => void;
};

/**
 * The reveal control for credential fields, deliberately outside the trace.
 *
 * Two reasons it is not an inline button on the row. It cannot be hit by
 * accident while arrowing through the trace, and it has room to say what
 * revealing costs — which is the point. The terminal authentication code is
 * issued once at registration and the platform has no way to rotate it, so a
 * leak is permanent for the life of the unit, and the usual "it was only on
 * screen for a second" does not apply once it is in a screenshot or a recorded
 * screen share.
 *
 * Reveal is therefore armed and then confirmed, one field at a time, and
 * re-masks itself on a timer and whenever the inspected frame changes.
 */
export function CredentialReveal({
  fields,
  revealed,
  onReveal,
}: CredentialRevealProps) {
  const [armed, setArmed] = useState<number | null>(null);
  const [remaining, setRemaining] = useState(REVEAL_SECONDS);

  useEffect(() => {
    if (revealed === null) return;
    setArmed(null);
    const id = setInterval(() => setRemaining((r) => r - 1), 1000);
    return () => clearInterval(id);
  }, [revealed]);

  // The countdown is restarted by the confirm handler, not by the effect above.
  // An effect resetting it would run in the same commit as this one, which still
  // sees the previous render's `remaining` — left over at zero from the last
  // reveal — and would re-mask the field the instant it was revealed.
  useEffect(() => {
    if (revealed !== null && remaining <= 0) onReveal(null);
  }, [revealed, remaining, onReveal]);

  const confirmReveal = (index: number) => {
    setRemaining(REVEAL_SECONDS);
    onReveal(index);
  };

  const sensitive = fields
    .map((f, index) => ({ f, index }))
    .filter(({ f }) => f.sensitive);

  if (sensitive.length === 0) return null;

  return (
    <div className="credential">
      {sensitive.map(({ f, index }) => {
        if (revealed === index) {
          return (
            <div className="credential-row live" key={index}>
              <span className="bad">⚿ {f.name} is revealed</span>
              <span className="muted">
                re-masking in {Math.max(0, remaining)}s
              </span>
              <button
                type="button"
                className="btn"
                onClick={() => onReveal(null)}
              >
                hide now
              </button>
            </div>
          );
        }

        if (armed === index) {
          return (
            <div className="credential-row armed" key={index}>
              <p>
                <strong>{f.name}</strong> is this terminal&rsquo;s permanent
                authentication credential. It is issued once at registration and
                the platform cannot rotate it — a device that leaks it can only
                be re-secured by a physical visit. Anyone holding it can present
                themselves to the gateway as this vehicle.
              </p>
              <p className="muted">
                Revealing also unmasks the bytes it occupies in the hex dump, so
                a screenshot or a shared screen leaks it permanently. It
                re-masks itself after {REVEAL_SECONDS} seconds.
              </p>
              <div className="credential-actions">
                <button
                  type="button"
                  className="btn danger"
                  onClick={() => confirmReveal(index)}
                >
                  reveal for {REVEAL_SECONDS}s
                </button>
                <button
                  type="button"
                  className="btn"
                  onClick={() => setArmed(null)}
                >
                  cancel
                </button>
              </div>
            </div>
          );
        }

        return (
          <div className="credential-row" key={index}>
            <span className="muted">
              ⚿ {f.name} is redacted — it is a permanent, unrotatable device
              credential.
            </span>
            <button
              type="button"
              className="btn"
              onClick={() => setArmed(index)}
            >
              reveal…
            </button>
          </div>
        );
      })}
    </div>
  );
}
