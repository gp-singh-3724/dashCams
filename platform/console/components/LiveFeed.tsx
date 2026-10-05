"use client";

import { useEffect, useRef, useState } from "react";
import { subscribeEvents, type WireEvent } from "@/lib/api";
import { coord, skew } from "@/lib/format";

const MAX_ROWS = 300;

/**
 * The live decoded-event feed.
 *
 * This is the view that makes the gateway legible during bring-up: it shows what
 * the platform actually understood from each frame, which is the only way to
 * tell "the device is broken" apart from "our device profile is wrong".
 */
export function LiveFeed({ device }: { device?: string }) {
  const [events, setEvents] = useState<WireEvent[]>([]);
  const [connected, setConnected] = useState(false);
  const [paused, setPaused] = useState(false);
  const [held, setHeld] = useState(0);

  // The SSE callback is registered once per device, so it reads the pause flag
  // through a ref rather than closing over the state value, which would be
  // stale from the moment the subscription is created.
  const pausedRef = useRef(false);
  const buffer = useRef<WireEvent[]>([]);

  useEffect(() => {
    // Reported by the EventSource itself rather than assumed at subscribe time.
    // Setting it here would light up "● streaming" for a gateway that is not
    // running at all, which is the one case an operator most needs told.
    setConnected(false);
    const stop = subscribeEvents((ev) => {
      // Pausing buffers rather than discards. An operator pauses precisely
      // because something interesting went past, so throwing away what arrives
      // next destroys the evidence they stopped to read.
      if (pausedRef.current) {
        buffer.current = [ev, ...buffer.current].slice(0, MAX_ROWS);
        setHeld(buffer.current.length);
        return;
      }
      setEvents((prev) => [ev, ...prev].slice(0, MAX_ROWS));
    }, { ...(device ? { device } : {}), onStatus: setConnected });
    return () => {
      stop();
      setConnected(false);
    };
  }, [device]);

  function togglePause() {
    const next = !paused;
    setPaused(next);
    pausedRef.current = next;
    if (!next && buffer.current.length > 0) {
      const flushed = buffer.current;
      buffer.current = [];
      setHeld(0);
      setEvents((prev) => [...flushed, ...prev].slice(0, MAX_ROWS));
    }
  }

  return (
    <div className="panel">
      <h2>
        Live events{" "}
        <span className={connected ? "ok" : "muted"}>
          {connected ? "● streaming" : "○ disconnected"}
        </span>
      </h2>

      <div style={{ marginBottom: 8 }}>
        <button className="btn" onClick={togglePause} aria-pressed={paused}>
          {paused ? "Resume" : "Pause"}
        </button>{" "}
        <span className="muted" style={{ fontSize: 12 }}>
          {events.length} of last {MAX_ROWS}
        </span>{" "}
        {paused && (
          <span className={held > 0 ? "warn" : "muted"} style={{ fontSize: 12 }}>
            paused{held > 0 ? ` · ${held} new event${held === 1 ? "" : "s"} held` : ""}
          </span>
        )}
      </div>

      {events.length === 0 ? (
        <div className="empty">
          Waiting for events. Start the gateway and run the simulator.
        </div>
      ) : (
        <div className="feed">
          {events.map((ev, i) => (
            <EventRow key={`${ev.device_id}-${ev.sequence}-${i}`} ev={ev} />
          ))}
        </div>
      )}
    </div>
  );
}

function EventRow({ ev }: { ev: WireEvent }) {
  const s = skew(ev.clock_skew_seconds);
  return (
    <div className="row">
      <span className="kind">{ev.kind}</span>
      <span className="dev">{ev.device_id || "—"}</span>
      {ev.lat !== undefined && (
        <span>
          {coord(ev.lat)}, {coord(ev.lon)}
        </span>
      )}
      {ev.speed_kph !== undefined && <span>{ev.speed_kph.toFixed(1)} km/h</span>}
      {ev.fixed === false && <span className="warn">no fix</span>}
      {ev.transition && <span className="muted">{ev.transition}</span>}
      {ev.alarms?.map((a) => (
        <span key={a} className="bad">
          {a}
        </span>
      ))}
      {/* Clock skew is called out inline because it is silent otherwise: a
          device left on the vendor's default timezone reports plausible times
          that are hours wrong. */}
      {s.alarming && <span className="bad">clock {s.text}</span>}
      {ev.unknown_tlvs ? (
        <span className="warn">{ev.unknown_tlvs} unknown TLV</span>
      ) : null}
    </div>
  );
}
