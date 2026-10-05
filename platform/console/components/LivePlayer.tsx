"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { describeLiveFailure, liveURL, type Container } from "@/lib/media";
import {
  candidateMime,
  hasMediaSource,
  InitSegmentError,
  isMimeSupported,
  readInitSegment,
} from "@/lib/mp4";

/**
 * Live video for one channel, over Media Source Extensions.
 *
 * The console has no media dependencies and is not getting any, so the picture
 * is assembled here: fetch the fragmented-MP4 endpoint, read the response as a
 * stream, and append each chunk to a SourceBuffer. That is also the only route
 * that works for the whole fleet — the FLV endpoint is a dead end for H.265,
 * which half the variants can be configured to emit.
 */

/**
 * fMP4 always, never FLV. A browser cannot demux FLV without a JavaScript
 * demuxer, and requesting .flv for an H.265 channel is a 415 by design; the
 * .mp4 endpoint carries both codecs. The FLV endpoint is still surfaced to the
 * operator as a copyable URL for VLC/ffplay — see StreamPicker.
 */
const CONTAINER: Container = "mp4";

/**
 * Buffer-eviction policy.
 *
 * A live stream never ends, so the SourceBuffer grows for as long as the tab is
 * open. Browsers cap it (Chrome's video budget is on the order of a hundred
 * megabytes) and then appendBuffer throws QuotaExceededError — which means a
 * player left open on the wall display overnight dies at dawn, not at ten
 * seconds, which is why it survives testing. So everything further behind the
 * playhead than KEEP_BEHIND_SECONDS is evicted once the buffer exceeds
 * EVICT_ABOVE_SECONDS. Enough history is kept that an operator can step back a
 * few seconds to re-read a number plate.
 */
const KEEP_BEHIND_SECONDS = 30;
const EVICT_ABOVE_SECONDS = 90;
/** Under quota pressure, keep only what the decoder needs right now. */
const PANIC_KEEP_BEHIND_SECONDS = 2;

/**
 * Seeking exactly to the buffered end leaves the decoder with nothing to
 * decode, so the element immediately re-enters `waiting` and the operator sees
 * a freeze instead of live video. Land a fraction of a second inside instead.
 */
const LIVE_EDGE_MARGIN = 0.25;

/** Drift thresholds, in seconds behind the live edge. */
const DRIFT_WARN = 5;
const DRIFT_BAD = 15;

/** How often playback health is sampled, and how long a frozen playhead is tolerated. */
const MONITOR_INTERVAL_MS = 500;
const FROZEN_SECONDS = 3;

type Phase =
  | { kind: "connecting" }
  | { kind: "buffering" }
  | { kind: "playing" }
  /** 404: the normal resting state of a camera nobody has asked to stream. */
  | { kind: "offline"; message: string; hint?: string }
  | { kind: "unsupported"; message: string; hint?: string }
  | { kind: "ended"; message: string }
  | { kind: "failed"; message: string; hint?: string };

/** A phase no playback event may overwrite. */
function isTerminal(p: Phase): boolean {
  return (
    p.kind === "offline" ||
    p.kind === "unsupported" ||
    p.kind === "ended" ||
    p.kind === "failed"
  );
}

type Health = {
  /** Seconds between the playhead and the newest buffered frame, or null when unknown. */
  behindLive: number | null;
  /** Seconds the playhead has not advanced while playback was meant to be running. */
  frozenFor: number;
  /** Seconds of media currently held in the SourceBuffer. */
  buffered: number;
};

const NO_HEALTH: Health = { behindLive: null, frozenFor: 0, buffered: 0 };

export type LivePlayerProps = {
  /** 15-digit IMEI, as the media server keys its streams. */
  terminal: string;
  channel: number;
  /** Codec family from /streams: "h264", "h265" or "unknown". */
  codec: string;
  /** Camera role, when the device profile explains the channel number. */
  role: string | null;
};

export function LivePlayer({ terminal, channel, codec, role }: LivePlayerProps) {
  const videoRef = useRef<HTMLVideoElement>(null);
  const [phase, setPhase] = useState<Phase>({ kind: "connecting" });
  const [health, setHealth] = useState<Health>(NO_HEALTH);
  const [track, setTrack] = useState<string | null>(null);
  // Bumped to force the whole connection to be rebuilt from scratch.
  const [attempt, setAttempt] = useState(0);

  const url = liveURL(terminal, channel, CONTAINER);

  useEffect(() => {
    const video = videoRef.current;
    if (!video) return;

    setPhase({ kind: "connecting" });
    setHealth(NO_HEALTH);
    setTrack(null);

    if (!hasMediaSource()) {
      setPhase({
        kind: "unsupported",
        message: "This browser has no Media Source Extensions.",
        hint: "The console needs MSE to play fragmented MP4. Use a current Chrome, Edge, Firefox or Safari.",
      });
      return;
    }
    // Ask before connecting: a browser with no HEVC decoder is a fact the
    // operator should be told, not a black rectangle behind a 200 OK.
    const probe = candidateMime(codec);
    if (!isMimeSupported(probe)) {
      setPhase({
        kind: "unsupported",
        message: `This browser cannot decode ${codec.toUpperCase()}.`,
        hint:
          codec.toLowerCase() === "h265"
            ? "HEVC in MSE needs hardware support plus a browser that exposes it — Safari, or Chrome on a machine with an HEVC decoder. The stream itself is fine; nothing on the device needs changing."
            : `MediaSource.isTypeSupported rejected ${probe}.`,
      });
      return;
    }

    const controller = new AbortController();
    const mediaSource = new MediaSource();
    const objectURL = URL.createObjectURL(mediaSource);
    let sourceBuffer: SourceBuffer | null = null;
    let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    let disposed = false;

    /** Refuses to overwrite a phase that already explains why playback stopped. */
    const softPhase = (next: Phase) =>
      setPhase((prev) => (isTerminal(prev) ? prev : next));

    const onPlaying = () => softPhase({ kind: "playing" });
    const onWaiting = () => softPhase({ kind: "buffering" });
    const onMediaError = () => {
      const err = video.error;
      // softPhase: an element-level error raised after the stream already
      // ended, or after a 404 was reported, would replace an accurate
      // explanation with a vague one.
      softPhase({
        kind: "failed",
        message: "The browser stopped decoding this stream.",
        hint: err ? `${err.message || "media error"} (code ${err.code})` : undefined,
      });
    };
    video.addEventListener("playing", onPlaying);
    video.addEventListener("waiting", onWaiting);
    video.addEventListener("error", onMediaError);

    const pump = async () => {
      // Live media has no known duration. Left at NaN, the element treats the
      // newest buffered frame as the end of the media and fires `ended` every
      // time playback catches up to the live edge.
      try {
        mediaSource.duration = Infinity;
      } catch {
        // Not fatal; some implementations refuse before the first append.
      }

      let res: Response;
      try {
        res = await fetch(url, { signal: controller.signal, cache: "no-store" });
      } catch (e) {
        if (!disposed) setPhase(networkFailure(e));
        return;
      }
      if (disposed) return;

      if (!res.ok) {
        const failure = describeLiveFailure(
          res.status,
          CONTAINER,
          await problemDetail(res),
        );
        setPhase(
          failure.notPublishing
            ? { kind: "offline", message: failure.message, hint: failure.hint }
            : { kind: "failed", message: failure.message, hint: failure.hint },
        );
        return;
      }
      if (!res.body) {
        setPhase({
          kind: "failed",
          message: "This browser did not give the response a readable body.",
          hint: "Streaming fetch is required to play live video here.",
        });
        return;
      }

      softPhase({ kind: "buffering" });
      reader = res.body.getReader();

      // Bytes received before the init segment is complete. The muxer writes
      // ftyp+moov first, but a chunk boundary can fall anywhere inside it.
      let head: Uint8Array = new Uint8Array(0);

      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (disposed) return;
          if (done) break;
          if (!value || value.byteLength === 0) continue;

          if (!sourceBuffer) {
            head = concat(head, value);
            const init = readInitSegment(head);
            if (!init) continue;

            // The exact codec string from the stream's own avcC/hvcC, rather
            // than the family name from /streams: this is what decides whether
            // the browser accepts the SourceBuffer at all.
            if (!isMimeSupported(init.mime)) {
              setPhase({
                kind: "unsupported",
                message: `This browser cannot decode ${init.codec}.`,
                hint: `The device is publishing ${init.width}×${init.height} ${codec.toUpperCase()}; MediaSource.isTypeSupported rejected ${init.mime}.`,
              });
              // This is the one exit from pump() that the effect's cleanup does
              // not cover. Every other path either drains the body or is reached
              // because the component is going away; here the component stays
              // mounted showing the overlay, and cleanup runs only on unmount or
              // a change of [url, codec, attempt]. Returning with the reader
              // still held leaves the HTTP body open and the media node counting
              // a subscriber for as long as the operator leaves the page up —
              // which, on an unsupported codec, is exactly the case where they
              // sit and read the message.
              controller.abort();
              void reader?.cancel().catch(() => undefined);
              return;
            }
            sourceBuffer = mediaSource.addSourceBuffer(init.mime);
            sourceBuffer.mode = "segments";
            setTrack(`${init.codec} · ${init.width}×${init.height}`);
            // `head` holds the init segment and whatever media bytes shared its
            // chunk, and both must be appended.
            await append(sourceBuffer, video, head);
            head = new Uint8Array(0);
            continue;
          }

          await append(sourceBuffer, video, value);
        }

        // A clean end of body is the media server closing the subscription:
        // the device stopped publishing, or the stream was evicted from the
        // hub. Signal it to the element so the tail of the buffer still plays.
        if (mediaSource.readyState === "open") mediaSource.endOfStream();
        setPhase({
          kind: "ended",
          message: "The stream ended — the device stopped publishing.",
        });
      } catch (e) {
        if (disposed || controller.signal.aborted) return;
        if (e instanceof InitSegmentError) {
          setPhase({
            kind: "failed",
            message: "The media server sent an MP4 this player cannot configure.",
            hint: e.message,
          });
          return;
        }
        if (e instanceof QuotaError) {
          setPhase({
            kind: "failed",
            message: "The browser ran out of buffer for this stream.",
            hint: "Evicting played-out media and snapping to the live edge still could not make room — the stream's bitrate is beyond what this browser will buffer. Reconnecting starts from empty.",
          });
          return;
        }
        setPhase(networkFailure(e));
      }
    };

    mediaSource.addEventListener("sourceopen", () => void pump(), {
      once: true,
    });
    video.src = objectURL;

    return () => {
      disposed = true;
      // Order matters. Abort first so the media server sees the disconnect and
      // drops its subscription; cancel the reader too, because an aborted fetch
      // whose reader is still held can keep the connection alive — and this
      // page switches channels every few seconds in normal use, so one leaked
      // connection per click becomes a real load on the media server.
      controller.abort();
      void reader?.cancel().catch(() => undefined);
      video.removeEventListener("playing", onPlaying);
      video.removeEventListener("waiting", onWaiting);
      video.removeEventListener("error", onMediaError);
      try {
        if (mediaSource.readyState === "open") mediaSource.endOfStream();
      } catch {
        // endOfStream throws if a buffer is mid-update; the source is being
        // discarded either way.
      }
      video.removeAttribute("src");
      video.load();
      URL.revokeObjectURL(objectURL);
    };
  }, [url, codec, attempt]);

  // Playback health. Nothing else notices silent drift: a player that fell
  // forty seconds behind is still "playing", still shows moving pictures, and
  // is showing an operator something that already happened.
  useEffect(() => {
    const video = videoRef.current;
    if (!video) return;

    let lastTime = -1;
    let lastAdvance = Date.now();

    const id = window.setInterval(() => {
      const now = Date.now();
      const ranges = video.buffered;
      if (ranges.length === 0) {
        setHealth(NO_HEALTH);
        return;
      }
      const end = ranges.end(ranges.length - 1);
      const start = ranges.start(0);

      if (video.currentTime !== lastTime) {
        lastTime = video.currentTime;
        lastAdvance = now;
      }
      const running = !video.paused && !video.ended && video.readyState > 0;

      setHealth({
        behindLive: Math.max(0, end - video.currentTime),
        frozenFor: running ? (now - lastAdvance) / 1000 : 0,
        buffered: end - start,
      });
    }, MONITOR_INTERVAL_MS);

    return () => window.clearInterval(id);
  }, [url, attempt]);

  const jumpToLive = useCallback(() => {
    const video = videoRef.current;
    if (!video) return;
    const ranges = video.buffered;
    if (ranges.length === 0) return;
    const target = Math.max(0, ranges.end(ranges.length - 1) - LIVE_EDGE_MARGIN);
    if (target > video.currentTime) video.currentTime = target;
    void video.play().catch(() => undefined);
  }, []);

  const reconnect = useCallback(() => setAttempt((n) => n + 1), []);

  const frozen = health.frozenFor >= FROZEN_SECONDS;
  const status = describePhase(phase, frozen);
  const behind = health.behindLive;

  return (
    <div className="panel">
      <h2>
        {role ?? `channel ${channel}`} · <span className="mono">{terminal}</span>{" "}
        · ch {channel} · {codec}
      </h2>

      <div className="video-frame">
        {/* Muted: the fMP4 muxer carries video only, and muted is also what
            lets the element autoplay without a user gesture. Native controls
            are kept because they are keyboard accessible for free. */}
        <video
          ref={videoRef}
          controls
          muted
          playsInline
          autoPlay
          aria-label={`Live video, ${role ?? `channel ${channel}`}, device ${terminal}`}
        />
        {phase.kind !== "playing" && (
          <div className="video-overlay">
            <p className={`overlay-title ${status.tone}`}>{status.text}</p>
            {"message" in phase && <p className="overlay-body">{phase.message}</p>}
            {"hint" in phase && phase.hint && (
              <p className="overlay-hint">{phase.hint}</p>
            )}
          </div>
        )}
      </div>

      <div className="status-line" role="status" aria-live="polite">
        <span className={status.tone}>● {status.text}</span>
        <span className={driftTone(behind, frozen)}>
          {behind === null ? "latency —" : `${behind.toFixed(1)}s behind live`}
        </span>
        <span className="muted">{health.buffered.toFixed(0)}s buffered</span>
        {track && <span className="muted">{track}</span>}
        <span className="spacer" />
        <button
          type="button"
          className="btn"
          onClick={jumpToLive}
          disabled={behind === null || behind < LIVE_EDGE_MARGIN * 2}
        >
          Jump to live
        </button>
        <button type="button" className="btn" onClick={reconnect}>
          Reconnect
        </button>
      </div>

      {frozen && phase.kind === "playing" && (
        <p className="warn note">
          The picture has not advanced for {health.frozenFor.toFixed(0)}s. The
          device may have stopped sending frames while the connection stayed
          open.
        </p>
      )}
      {behind !== null && behind > DRIFT_WARN && (
        <p className="warn note">
          Playback has drifted {behind.toFixed(0)}s behind the live edge — this
          is history, not the road ahead. Jump to live to catch up.
        </p>
      )}
      <p className="muted note mono">{url}</p>
    </div>
  );
}

function describePhase(
  phase: Phase,
  frozen: boolean,
): { text: string; tone: string } {
  switch (phase.kind) {
    case "connecting":
      return { text: "connecting", tone: "muted" };
    case "buffering":
      return { text: "buffering", tone: "warn" };
    case "playing":
      return frozen
        ? { text: "stalled", tone: "bad" }
        : { text: "live", tone: "ok" };
    case "offline":
      return { text: "not publishing", tone: "muted" };
    case "unsupported":
      return { text: "unsupported", tone: "warn" };
    case "ended":
      return { text: "ended", tone: "muted" };
    case "failed":
      return { text: "failed", tone: "bad" };
  }
}

function driftTone(behind: number | null, frozen: boolean): string {
  if (behind === null) return "muted";
  if (frozen || behind > DRIFT_BAD) return "bad";
  if (behind > DRIFT_WARN) return "warn";
  return "muted";
}

/** Signals that eviction could not make room; distinct from any other append failure. */
class QuotaError extends Error {
  constructor(cause: unknown) {
    super("SourceBuffer quota exceeded after eviction");
    this.name = "QuotaError";
    this.cause = cause;
  }
}

/**
 * Appends one chunk, evicting played-out media first and again on quota
 * pressure.
 *
 * Appends are awaited one at a time: SourceBuffer allows exactly one operation
 * in flight, and the natural alternative — a queue — would let the reader run
 * ahead of the decoder and hold the whole stream in JavaScript memory instead.
 * Back-pressuring the reader is also what makes the TCP window shrink when this
 * tab cannot keep up, which is how the media server learns the viewer is slow.
 */
async function append(
  sb: SourceBuffer,
  video: HTMLVideoElement,
  data: Uint8Array,
): Promise<void> {
  await evict(sb, video, KEEP_BEHIND_SECONDS, EVICT_ABOVE_SECONDS);
  try {
    await appendOnce(sb, data);
  } catch (e) {
    if (!isQuotaExceeded(e)) throw e;
    // The budget is per browser, not per policy, so a high-bitrate stream can
    // hit it below EVICT_ABOVE_SECONDS. Drop everything the decoder is not
    // about to need and try once more.
    //
    // Nothing in front of the playhead can be freed, so a playhead left far
    // behind — paused, or drifted — pins the entire buffer and no amount of
    // eviction helps. Snapping it forward is what makes the retry able to
    // succeed, and on a live view it is also the right answer: the choice here
    // is between showing the road now and showing nothing at all.
    if (sb.buffered.length > 0) {
      const live = sb.buffered.end(sb.buffered.length - 1);
      if (live - video.currentTime > KEEP_BEHIND_SECONDS) {
        video.currentTime = Math.max(0, live - LIVE_EDGE_MARGIN);
      }
    }
    await evict(sb, video, PANIC_KEEP_BEHIND_SECONDS, 0);
    try {
      await appendOnce(sb, data);
    } catch (retry) {
      if (isQuotaExceeded(retry)) throw new QuotaError(retry);
      throw retry;
    }
  }
}

function appendOnce(sb: SourceBuffer, data: Uint8Array): Promise<void> {
  return operation(sb, () => sb.appendBuffer(data));
}

/**
 * Removes buffered media behind the playhead.
 *
 * Only strictly behind: removing across currentTime would pull the ground out
 * from under the decoder and stall playback.
 */
async function evict(
  sb: SourceBuffer,
  video: HTMLVideoElement,
  keepBehind: number,
  onlyAbove: number,
): Promise<void> {
  if (sb.buffered.length === 0) return;
  const start = sb.buffered.start(0);
  const end = sb.buffered.end(sb.buffered.length - 1);
  if (end - start < onlyAbove) return;

  const until = video.currentTime - keepBehind;
  // Sub-second removals cost an operation round-trip and free nothing.
  if (until - start < 1) return;
  await operation(sb, () => sb.remove(start, until));
}

/** Runs one SourceBuffer operation to completion. */
function operation(sb: SourceBuffer, start: () => void): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    const done = () => {
      cleanup();
      resolve();
    };
    const failed = () => {
      cleanup();
      reject(new Error("SourceBuffer operation failed"));
    };
    const cleanup = () => {
      sb.removeEventListener("updateend", done);
      sb.removeEventListener("error", failed);
    };
    sb.addEventListener("updateend", done);
    sb.addEventListener("error", failed);
    try {
      start();
    } catch (e) {
      cleanup();
      reject(e);
    }
  });
}

function isQuotaExceeded(e: unknown): boolean {
  return e instanceof DOMException && e.name === "QuotaExceededError";
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

/** Explains a fetch or read rejection that is not an abort. */
function networkFailure(e: unknown): Phase {
  const detail = e instanceof Error ? e.message : String(e);
  return {
    kind: "failed",
    message: "The connection to the media server dropped.",
    hint: `${detail}. The device may still be publishing — reconnect to attach again.`,
  };
}

/** Reads the media server's JSON problem body, if it sent one. */
async function problemDetail(res: Response): Promise<string | undefined> {
  try {
    const body: unknown = await res.json();
    if (body === null || typeof body !== "object") return undefined;
    const detail = (body as Record<string, unknown>).detail;
    return typeof detail === "string" ? detail : undefined;
  } catch {
    return undefined;
  }
}
