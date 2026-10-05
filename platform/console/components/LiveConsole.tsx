"use client";

import { useCallback, useState } from "react";
import { usePolled } from "@/components/Poller";
import { LivePlayer } from "@/components/LivePlayer";
import { fetchDevices, type DeviceView } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import {
  channelRole,
  fetchStreams,
  isH265,
  MEDIA_API,
  streamID,
  type MediaStreamInfo,
} from "@/lib/media";

/**
 * Stream picker plus player.
 *
 * /streams lists what is publishing right now, which is not the same as what
 * exists: a camera appears here only after a live-stream command has been
 * dispatched to the device and the first frames have arrived. So the empty
 * state is the normal state, and it says so rather than reading as a fault.
 */

type Selection = {
  terminal: string;
  channel: number;
  codec: string;
  role: string | null;
};

type Snapshot = {
  streams: MediaStreamInfo[];
  /** null when the gateway is unreachable; the media plane still works without it. */
  devices: DeviceView[] | null;
};

export function LiveConsole() {
  const [selection, setSelection] = useState<Selection | null>(null);

  const fetcher = useCallback(async (signal: AbortSignal): Promise<Snapshot> => {
    const [streams, devices] = await Promise.all([
      fetchStreams(signal),
      // The gateway only supplies camera roles here. Losing it must not blank
      // the stream list — the media server is the authority on what is live.
      fetchDevices(signal).then(
        (d) => d.devices,
        () => null,
      ),
    ]);
    return { streams: streams.streams, devices };
  }, []);

  const { data, error } = usePolled(fetcher);

  const streams = data?.streams ?? [];
  const variants = new Map<string, string | undefined>(
    (data?.devices ?? []).map((d) => [d.device_id, d.variant]),
  );
  const known = new Set(streams.map((s) => streamID(s.terminal_id, s.channel)));
  const selectedID = selection
    ? streamID(selection.terminal, selection.channel)
    : null;

  return (
    <>
      <div className="panel">
        <h2>Publishing streams {data ? `(${streams.length})` : ""}</h2>

        {error && (
          <div className="err">
            {error} — is the media server running, and is {MEDIA_API} routed to
            it? A cross-origin media server will also fail here: jt-media sends
            no CORS headers, so the console must reach it same-origin.
          </div>
        )}

        {!error && streams.length === 0 ? (
          <div className="empty">
            No device is publishing video. A camera appears here only after a
            live-stream command has been dispatched to it — an empty list is the
            fleet&rsquo;s resting state, not a fault.
          </div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>camera</th>
                <th>IMEI</th>
                <th>ch</th>
                <th>codec</th>
                <th>last frame</th>
                <th>frames</th>
                <th>dropped</th>
                <th>viewers</th>
                <th>flv</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {streams.map((s) => {
                const id = streamID(s.terminal_id, s.channel);
                const variant = variants.get(s.terminal_id);
                const role = channelRole(variant, s.channel);
                const selected = id === selectedID;
                return (
                  <tr key={id} className={selected ? "selected" : undefined}>
                    <td>
                      {role ?? <span className="muted">channel {s.channel}</span>}
                    </td>
                    {/* No gateway session for a publishing device means the
                        control connection dropped while the media connection
                        stayed up: the device cannot be told to stop. */}
                    <td className={variants.size > 0 && !variants.has(s.terminal_id) ? "warn" : ""}>
                      {s.terminal_id}
                    </td>
                    <td>{s.channel}</td>
                    <td className={isH265(s.codec) ? "warn" : ""}>{s.codec}</td>
                    <td className="muted">{relativeTime(s.last_frame_at)}</td>
                    <td className="muted">
                      {s.frames.toLocaleString()}
                      {s.key_frames > 0 && (
                        <span className="muted"> / {s.key_frames} key</span>
                      )}
                    </td>
                    {/* Dropped frames are the viewer's fault, not the device's:
                        a subscriber that cannot keep up loses frames here. */}
                    <td className={s.dropped_frames > 0 ? "warn" : "muted"}>
                      {s.dropped_frames}
                    </td>
                    <td className="muted">{s.subscribers}</td>
                    <td
                      className="muted"
                      title={
                        s.flv_capable
                          ? "HTTP-FLV is available for this channel"
                          : "FLV has no tag type for H.265, so the .flv endpoint answers 415 for this channel. The console plays fragmented MP4, which carries both codecs."
                      }
                    >
                      {s.flv_capable ? "yes" : "no · h265"}
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn"
                        aria-pressed={selected}
                        onClick={() =>
                          setSelection(
                            selected
                              ? null
                              : {
                                  terminal: s.terminal_id,
                                  channel: s.channel,
                                  codec: s.codec,
                                  role,
                                },
                          )
                        }
                      >
                        {selected ? "Stop" : "Watch"}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {selection ? (
        <>
          {selectedID && data && !known.has(selectedID) && (
            <p className="warn note">
              This stream is no longer in /streams — the device stopped
              publishing. The player below is showing whatever is still buffered.
            </p>
          )}
          <LivePlayer
            key={selectedID}
            terminal={selection.terminal}
            channel={selection.channel}
            codec={selection.codec}
            role={selection.role}
          />
        </>
      ) : (
        streams.length > 0 && (
          <div className="panel">
            <div className="empty">
              Pick a channel above to open a viewer. Each viewer is one
              subscription against the media server, so only the channel you are
              watching costs bandwidth.
            </div>
          </div>
        )
      )}
    </>
  );
}
