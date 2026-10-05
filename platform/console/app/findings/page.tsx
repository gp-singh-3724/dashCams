"use client";

import { useCallback } from "react";
import { fetchFindings } from "@/lib/api";
import { usePolled } from "@/components/Poller";
import { relativeTime } from "@/lib/format";

/**
 * Protocol findings.
 *
 * This page is the point of the whole discovery pipeline. Every row is
 * something a device did that no profile explains — an unknown message id, an
 * unmapped alarm bit, a TLV nobody documented. The aggregate is, in effect, the
 * list of protocol bindings the vendor has never supplied, which is an
 * engineering artefact and a commercial one at the same time.
 */
export default function Findings() {
  const fetcher = useCallback((signal: AbortSignal) => fetchFindings(signal), []);
  const { data, error } = usePolled(fetcher);

  const ranked = Object.entries(data?.by_key ?? {}).sort((a, b) => b[1] - a[1]);

  return (
    <>
      <div className="panel">
        <h2>By key {data ? `· ${data.total} total` : ""}</h2>
        {error && <div className="err">{error}</div>}
        {ranked.length === 0 ? (
          <div className="empty">
            No findings. Everything the devices sent was fully explained by
            their profiles.
          </div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>key</th>
                <th>count</th>
              </tr>
            </thead>
            <tbody>
              {ranked.map(([key, count]) => (
                <tr key={key}>
                  <td>{key}</td>
                  {/* A key seen once is a curiosity; the same key seen
                      thousands of times is a device-profile gap. */}
                  <td className={count > 100 ? "bad" : "warn"}>{count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="panel">
        <h2>Recent</h2>
        {!data?.recent.length ? (
          <div className="empty">Nothing recorded yet.</div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>when</th>
                <th>kind</th>
                <th>key</th>
                <th>device</th>
                <th>detail</th>
              </tr>
            </thead>
            <tbody>
              {[...data.recent].reverse().map((f, i) => (
                <tr key={`${f.session_id}-${f.key}-${i}`}>
                  <td className="muted">{relativeTime(f.at)}</td>
                  <td className="warn">{f.kind}</td>
                  <td>{f.key}</td>
                  <td className="muted">{f.device_id || "—"}</td>
                  <td className="muted">{f.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </>
  );
}
