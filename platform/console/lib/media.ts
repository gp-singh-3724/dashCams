// Client for the media server's delivery API (jt-media/internal/httpd).
//
// The media plane is a separate process from the gateway and has its own
// contract, so it gets its own module rather than growing lib/api.ts: the two
// services fail independently and an operator needs to be told which one is
// down.
//
// Endpoints, as implemented by httpd.routes:
//
//   GET /streams                    — every stream currently publishing
//   GET /live/{terminal}/{ch}.mp4   — fragmented MP4, H.264 and H.265
//   GET /live/{terminal}/{ch}.flv   — HTTP-FLV, H.264 only (415 for H.265)
//   GET /healthz
//
// {terminal} is the device's 15-digit IMEI. The media server keys streams by
// IMEI rather than by the zero-padded BCD form that arrives on the JT/T 1078
// wire, precisely so that this URL is the one an operator can guess.

import { fetchJSON } from "@/lib/api";

/**
 * Base URL of the media server.
 *
 * The default is same-origin `/media`, which next.config.ts rewrites to the
 * media server. That indirection exists because httpd sends no CORS headers:
 * a cross-origin `fetch` of /streams or of a live segment stream is blocked by
 * the browser before the media server ever sees it. Deployments that front
 * both the console and the media server with one reverse proxy can point this
 * at any same-origin prefix.
 */
export const MEDIA_API = process.env.NEXT_PUBLIC_MEDIA_API ?? "/media";

/** Container the live endpoint can deliver. */
export type Container = "mp4" | "flv";

/** hub.StreamKey. */
export type StreamKey = {
  terminal_id: string;
  channel: number;
};

/**
 * hub.StreamInfo — one publishing stream.
 *
 * Note what is *not* here: a camera role. The media plane only ever sees a
 * JT/T 1078 logical channel number, so the role has to come from the device
 * profile on the gateway side; see {@link channelRole}.
 */
export type MediaStreamInfo = {
  key: StreamKey;
  terminal_id: string;
  channel: number;
  /** "h264", "h265" or "unknown" (au.Codec.String). */
  codec: string;
  has_video: boolean;
  has_audio: boolean;
  /** False for H.265: FLV has no way to carry it. */
  flv_capable: boolean;
  started_at: string;
  last_frame_at: string;
  frames: number;
  key_frames: number;
  bytes: number;
  subscribers: number;
  /** Frames dropped because a subscriber could not keep up — slow viewers, not lossy devices. */
  dropped_frames: number;
  gop_frames: number;
  gop_bytes: number;
};

export type StreamsResponse = {
  streams: MediaStreamInfo[];
  count: number;
};

export function fetchStreams(signal?: AbortSignal) {
  return fetchJSON<StreamsResponse>(`${MEDIA_API}/streams`, signal);
}

/** URL of a live stream in the given container. */
export function liveURL(
  terminal: string,
  channel: number,
  container: Container,
): string {
  return `${MEDIA_API}/live/${encodeURIComponent(terminal)}/${channel}.${container}`;
}

/** Stable identity for a stream, matching hub.StreamKey.String(). */
export function streamID(terminal: string, channel: number): string {
  return `${terminal}/${channel}`;
}

export function isH265(codec: string): boolean {
  return codec.toLowerCase() === "h265";
}

/**
 * Camera role for a logical channel on a device variant.
 *
 * /streams carries channel numbers only, and a bare "channel 2" tells an
 * operator nothing about which camera they are about to watch. The mapping
 * lives in the vendor device profiles (testdata/profiles/vendor/*.yaml), keyed
 * by the variant the gateway resolved for the session, so it is reproduced
 * here rather than guessed from the number.
 *
 * It returns null rather than inventing a label when the variant is unknown or
 * the channel is not in its profile: open question 3 in the platform README is
 * that the Front+Rear vendor document contradicts itself on channel numbering,
 * so a confidently wrong label here would be worse than a bare number.
 */
export function channelRole(
  variant: string | undefined,
  channel: number,
): string | null {
  const roles = CHANNEL_ROLES[variant ?? ""];
  return roles?.[channel] ?? null;
}

const CHANNEL_ROLES: Record<string, Record<number, string> | undefined> = {
  front: { 1: "front" },
  front_rear: { 1: "front", 2: "rear" },
  front_cabin: { 1: "front", 2: "cabin" },
};

/** A failure the operator can act on, separated from one they cannot. */
export type MediaFailure = {
  /** True when nothing is wrong with the platform — the device is just not streaming. */
  notPublishing: boolean;
  message: string;
  hint?: string;
};

/**
 * Explains a non-OK response from the live endpoint.
 *
 * Every status here is one httpd actually emits, and each means something
 * different operationally, so they are not collapsed into "request failed".
 */
export function describeLiveFailure(
  status: number,
  container: Container,
  detail?: string,
): MediaFailure {
  switch (status) {
    case 404:
      // Not an error in the platform. A device only publishes after it has
      // been told to start a live stream, so 404 is the resting state of every
      // camera in the fleet.
      return {
        notPublishing: true,
        message: "This device is not publishing on this channel.",
        hint: "Send a live-stream command to the device, then it will appear in the stream list.",
      };
    case 415:
      // Only reachable on the .flv endpoint: FLV has no tag type for HEVC, so
      // the media server refuses at request time rather than serving a black
      // player with a 200.
      return {
        notPublishing: false,
        message:
          container === "flv"
            ? "FLV cannot carry H.265. Use the fragmented-MP4 endpoint for this channel."
            : "The media server rejected the container for this stream.",
        hint: detail,
      };
    case 410:
      return {
        notPublishing: false,
        message: "The stream closed while the viewer was attaching.",
        hint: detail,
      };
    case 503:
      return {
        notPublishing: false,
        message: "The media server refused the subscription.",
        hint: detail ?? "It may be at its subscriber limit.",
      };
    case 400:
      return {
        notPublishing: false,
        message: "The media server rejected the stream path.",
        hint: detail,
      };
    default:
      return {
        notPublishing: false,
        message: `The media server answered ${status}.`,
        hint: detail,
      };
  }
}
