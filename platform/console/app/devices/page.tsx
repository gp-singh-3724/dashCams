"use client";

import { useCallback } from "react";
import { fetchDevices } from "@/lib/api";
import { usePolled } from "@/components/Poller";
import { relativeTime } from "@/lib/format";

export default function Devices() {
  const fetcher = useCallback((signal: AbortSignal) => fetchDevices(signal), []);
  const { data, error } = usePolled(fetcher);

  return (
    <div className="panel">
      <h2>Live sessions {data ? `(${data.count})` : ""}</h2>
      {error && <div className="err">{error}</div>}

      {!data?.devices.length ? (
        <div className="empty">No devices connected.</div>
      ) : (
        <table>
          <thead>
            <tr>
              <th>IMEI</th>
              <th>state</th>
              <th>profile</th>
              <th>variant</th>
              <th>remote</th>
              <th>last seen</th>
              <th>session</th>
            </tr>
          </thead>
          <tbody>
            {data.devices.map((d) => (
              <tr key={d.session_id}>
                <td>{d.device_id || <span className="muted">{d.claimed_id} (unauth)</span>}</td>
                <td className={d.state === "authenticated" ? "ok" : "warn"}>
                  {d.state}
                </td>
                {/* A device sitting on the bootstrap profile is a signal, not a
                    detail: it means profile resolution failed, and every vendor
                    TLV and alarm bit will decode as unknown until it is fixed. */}
                <td className={d.profile_id?.startsWith("baseline/") ? "warn" : ""}>
                  {d.profile_id ?? "—"}
                </td>
                <td className="muted">{d.variant ?? "—"}</td>
                <td className="muted">{d.remote}</td>
                <td className={d.idle_seconds > 60 ? "warn" : "muted"}>
                  {relativeTime(d.last_seen)}
                </td>
                <td className="muted">{d.session_id}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
