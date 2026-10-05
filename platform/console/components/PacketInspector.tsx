"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  fetchDevices,
  fetchFrames,
  frameBelongsTo,
  setCapture,
  ApiError,
  subscribeFrames,
  type CapturedFrame,
  type DeviceView,
} from "@/lib/api";
import { usePolled } from "@/components/Poller";
import { FrameDetail } from "@/components/FrameDetail";
import { FrameList } from "@/components/FrameList";

/** How many frames the console keeps. The gateway ring is the real archive. */
const MAX_FRAMES = 500;

/** How much history to pull when a device is selected. */
const SEED_LIMIT = 200;

type Counters = { captured: number; dropped: number };

export function PacketInspector() {
  const deviceFetcher = useCallback(
    (signal: AbortSignal) => fetchDevices(signal),
    [],
  );
  const { data: deviceData, error: deviceError } = usePolled(deviceFetcher);

  const [imei, setImei] = useState("");
  // A revealed frame is held separately from the feed. Merging it back would
  // let a later poll quietly overwrite it, or worse, leave an unredacted
  // credential sitting in the list after the reveal had timed out.
  const [unmasked, setUnmasked] = useState<CapturedFrame | null>(null);
  const [revealError, setRevealError] = useState<string | undefined>(undefined);
  const [frames, setFrames] = useState<CapturedFrame[]>([]);
  const [buffered, setBuffered] = useState<CapturedFrame[]>([]);
  const [paused, setPaused] = useState(false);
  const [live, setLive] = useState(false);
  const [selectedSeq, setSelectedSeq] = useState<number | null>(null);
  const [counters, setCounters] = useState<Counters | null>(null);
  const [framesError, setFramesError] = useState<string | null>(null);
  const [captureOn, setCaptureOn] = useState(false);
  // Global capture is set when the gateway process starts and has no toggle.
  // It is tracked separately because it explains frames arriving while the
  // per-device button reads "off".
  const [captureGlobal, setCaptureGlobal] = useState(false);
  const [captureBusy, setCaptureBusy] = useState(false);
  const [captureError, setCaptureError] = useState<string | null>(null);
  const [reloadToken, setReloadToken] = useState(0);

  const devices = useMemo(
    () =>
      (deviceData?.devices ?? []).filter(
        (d) => (d.device_id || d.claimed_id) !== "",
      ),
    [deviceData],
  );

  const device: DeviceView | undefined = devices.find(
    (d) => (d.device_id || d.claimed_id) === imei,
  );

  // A device that drops off the list while its capture is being read is the
  // normal case, not an edge one — a truck goes through a tunnel. Dropping the
  // selection would throw away the frames that explain why it dropped, so the
  // selection is kept and the list carries a marker for it.
  const stale = imei !== "" && device === undefined;

  // `paused` is read inside the SSE callback, which is created once per device.
  // A ref keeps that callback reading the current value without resubscribing —
  // tearing the stream down and back up on every pause would lose the frames
  // that arrive in between, which is the exact opposite of what pause promises.
  const pausedRef = useRef(paused);
  pausedRef.current = paused;

  const sessionId = device?.session_id;

  // Selecting a different device starts a different capture. Carrying frames,
  // buffered frames or a selection across would attribute one device's traffic
  // to another.
  useEffect(() => {
    setFrames([]);
    setBuffered([]);
    setSelectedSeq(null);
    setCounters(null);
    setFramesError(null);
    setCaptureError(null);
    setCaptureOn(false);
    setCaptureGlobal(false);
  }, [imei]);

  // Seed from the gateway's ring. This runs on device selection rather than on
  // capture-enable because the ring may already hold frames from an earlier
  // session — refusing to show them until capture is toggled again would be a
  // lie about what the gateway has.
  useEffect(() => {
    if (imei === "") return;
    const controller = new AbortController();
    // Shadowing-free name: `live` is already the stream indicator above.
    let current = true;
    fetchFrames(imei, SEED_LIMIT, controller.signal)
      .then((res) => {
        if (!current) return;
        setFrames(mergeFrames([], res.frames));
        setCounters({ captured: res.captured, dropped: res.dropped });
        // The gateway reports its own capture state, so the toggle shows what
        // the process is doing rather than what this tab last clicked. The two
        // diverge the moment a second operator opens the console or the gateway
        // restarts.
        setCaptureOn(res.capture);
        setCaptureGlobal(res.capture_global);
        setFramesError(null);
      })
      .catch((e: unknown) => {
        if (!current || controller.signal.aborted) return;
        setFramesError(e instanceof Error ? e.message : String(e));
      });
    return () => {
      current = false;
      controller.abort();
    };
  }, [imei, reloadToken]);

  useEffect(() => {
    if (imei === "") return;
    return subscribeFrames(
      (frame) => {
        if (!frameBelongsTo(frame, { imei, sessionId })) return;
        if (pausedRef.current) {
          setBuffered((prev) => mergeFrames(prev, [frame]));
          return;
        }
        setFrames((prev) => mergeFrames(prev, [frame]));
      },
      { device: imei, onStatus: setLive },
    );
  }, [imei, sessionId]);

  const toggleCapture = async (next: boolean) => {
    if (imei === "") return;
    setCaptureBusy(true);
    setCaptureError(null);
    try {
      await setCapture(imei, next);
      // Optimistic only until the reload lands: the seed fetch below re-reads
      // the gateway's own flag and is the value that sticks.
      setCaptureOn(next);
      setReloadToken((t) => t + 1);
    } catch (e: unknown) {
      setCaptureError(e instanceof Error ? e.message : String(e));
    } finally {
      setCaptureBusy(false);
    }
  };

  const release = () => {
    setFrames((prev) => mergeFrames(prev, buffered));
    setBuffered([]);
  };

  const selected = frames.find((f) => f.seq === selectedSeq) ?? null;

  // Selecting a different frame drops any credential already on screen, so a
  // reveal never outlives the frame it was granted for.
  useEffect(() => {
    setUnmasked(null);
    setRevealError(undefined);
  }, [selectedSeq]);

  const requestReveal = useCallback(() => {
    if (imei === "" || selectedSeq === null) return;
    setRevealError(undefined);
    fetchFrames(imei, SEED_LIMIT, undefined, true)
      .then((res) => {
        const match = res.frames.find((f) => f.seq === selectedSeq);
        if (match) {
          setUnmasked(match);
        } else {
          // The ring has moved on. Saying so beats showing the redaction and
          // letting the operator conclude the reveal is broken.
          setRevealError("That frame has aged out of the capture buffer.");
        }
      })
      .catch((err: unknown) => {
        setRevealError(
          err instanceof ApiError && err.status === 403
            ? "The gateway refuses to disclose credentials. Start it with -allow-credential-reveal to permit this."
            : `Reveal failed: ${err instanceof Error ? err.message : String(err)}`,
        );
      });
  }, [imei, selectedSeq]);
  const brokenCount = frames.filter((f) => f.decodeError !== "").length;

  return (
    <>
      <div className="panel">
        <h2>Packet capture</h2>

        {deviceError !== null && (
          <div className="err">
            {deviceError} — the gateway API is unreachable, so no device list and
            no capture. Nothing below is live.
          </div>
        )}

        <div className="toolbar">
          <label className="pick">
            device{" "}
            <select
              value={imei}
              onChange={(e) => setImei(e.target.value)}
              disabled={devices.length === 0 && imei === ""}
            >
              <option value="">
                {devices.length === 0
                  ? "no devices connected"
                  : "select a device…"}
              </option>
              {stale && (
                <option value={imei}>{imei} · session ended</option>
              )}
              {devices.map((d) => {
                const id = d.device_id || d.claimed_id;
                return (
                  <option key={d.session_id} value={id}>
                    {id}
                    {d.device_id === "" ? " (unauthenticated)" : ""} · {d.state}
                  </option>
                );
              })}
            </select>
          </label>

          <button
            type="button"
            className={`btn${captureOn ? " on" : ""}`}
            aria-pressed={captureOn}
            disabled={imei === "" || captureBusy}
            onClick={() => void toggleCapture(!captureOn)}
          >
            {captureBusy
              ? "…"
              : captureOn
                ? "● capturing — stop"
                : "○ capture is off — start"}
          </button>

          <button
            type="button"
            className={`btn${paused ? " on" : ""}`}
            aria-pressed={paused}
            disabled={imei === ""}
            onClick={() => {
              if (paused) release();
              setPaused(!paused);
            }}
          >
            {paused ? "resume live follow" : "pause live follow"}
          </button>

          {paused && buffered.length > 0 && (
            <button type="button" className="btn accent" onClick={release}>
              {buffered.length} new frame{buffered.length === 1 ? "" : "s"} —
              show
            </button>
          )}

          <button
            type="button"
            className="btn"
            disabled={imei === ""}
            onClick={() => setReloadToken((t) => t + 1)}
          >
            reload ring
          </button>

          <span className="spacer" />

          <span className={live ? "ok" : "muted"} title="frame stream">
            {live ? "● streaming" : "○ not streaming"}
          </span>
        </div>

        {captureError !== null && (
          <div className="err">
            capture toggle failed: {captureError}
            {/* The gateway's console CORS policy currently allows GET and
                OPTIONS only, so a browser will refuse this POST until it also
                allows POST. Saying so here saves the next person the network
                tab. */}
            <div className="muted">
              If the browser reported a CORS or network failure, the gateway is
              not yet accepting POST from this origin.
            </div>
          </div>
        )}

        <p className="note muted">
          Capture is off by default and nothing is recorded until it is turned
          on: frames carry raw payloads, including the terminal authentication
          code. The button reflects the gateway&rsquo;s own flag, re-read from
          the ring on every reload, not what this tab last asked for.
          {captureGlobal && (
            <>
              {" "}
              <span className="warn">
                Global capture is on for every device: this gateway was started
                recording the whole fleet, and the per-device button cannot turn
                that off.
              </span>
            </>
          )}
        </p>

        {counters !== null && (
          <p className="note mono muted">
            ring: {counters.captured} captured
            {counters.dropped > 0 && (
              <span className="warn"> · {counters.dropped} dropped</span>
            )}
            {frames.length > 0 && ` · showing ${frames.length}`}
            {brokenCount > 0 && (
              <span className="bad"> · {brokenCount} failed to decode</span>
            )}
          </p>
        )}
      </div>

      {imei === "" ? (
        <div className="panel">
          <div className="empty">
            Select a device to inspect its frames. Capture is per device and
            starts off.
          </div>
        </div>
      ) : (
        <div className="inspect">
          <div className="panel">
            <h2>Frames</h2>
            {framesError !== null && (
              <div className="err">
                {framesError} — the frame ring could not be read. If the gateway
                is running, this build may not serve the capture API yet.
              </div>
            )}
            {frames.length === 0 ? (
              <div className="empty">
                {framesError !== null
                  ? "Nothing to show."
                  : captureOn
                    ? "Capture is on. Waiting for this device to send or receive a frame."
                    : "No frames in the ring. Turn capture on to start recording."}
              </div>
            ) : (
              <FrameList
                frames={frames}
                selectedSeq={selectedSeq}
                onSelect={setSelectedSeq}
              />
            )}
          </div>

          <div className="panel">
            <h2>Frame</h2>
            {selected === null ? (
              <div className="empty">
                Select a frame to see its bytes and the decoder&rsquo;s field
                trace.
              </div>
            ) : (
              <FrameDetail
                frame={unmasked?.seq === selected.seq ? unmasked : selected}
                onRequestReveal={requestReveal}
                revealError={revealError}
              />
            )}
          </div>
        </div>
      )}
    </>
  );
}

/**
 * Merges new frames into the list, newest first.
 *
 * Ordered by capture sequence rather than timestamp: the sequence is the ring's
 * own counter and is total, whereas two frames on different connections can
 * share a timestamp to the microsecond. De-duplicating on it also absorbs the
 * overlap between the seed fetch and the live stream, which will both deliver
 * any frame that arrived while the fetch was in flight.
 */
function mergeFrames(
  existing: readonly CapturedFrame[],
  incoming: readonly CapturedFrame[],
): CapturedFrame[] {
  const bySeq = new Map<number, CapturedFrame>();
  for (const f of existing) bySeq.set(f.seq, f);
  for (const f of incoming) bySeq.set(f.seq, f);
  return [...bySeq.values()]
    .sort((a, b) => b.seq - a.seq)
    .slice(0, MAX_FRAMES);
}
