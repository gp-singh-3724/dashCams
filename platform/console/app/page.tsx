"use client";

import { useCallback } from "react";
import { fetchStats } from "@/lib/api";
import { usePolled } from "@/components/Poller";
import { LiveFeed } from "@/components/LiveFeed";

export default function Overview() {
  const fetcher = useCallback((signal: AbortSignal) => fetchStats(signal), []);
  const { data, error } = usePolled(fetcher);

  return (
    <>
      <div className="panel">
        <h2>Gateway</h2>
        {error && (
          <div className="err">
            {error} — is the gateway running with its API enabled?
          </div>
        )}
        <div className="grid">
          {/* Connection count is the headline number, not CPU. The control
              plane is tens of thousands of idle sockets carrying almost no
              bandwidth, so CPU sits near zero while descriptors and
              per-connection memory are the real ceiling. */}
          <Stat label="bound devices" v={data?.bound_devices} />
          <Stat label="active connections" v={data?.active_connections} />
          <Stat label="frames in" v={data?.frames_in} />
          <Stat label="frames out" v={data?.frames_out} />
          <Stat label="locations" v={data?.locations} />
          <Stat label="heartbeats" v={data?.heartbeats} />
          <Stat label="takeovers" v={data?.takeovers} tone="warn" />
          <Stat label="auth failures" v={data?.auth_failures} tone="bad" />
          <Stat label="unknown messages" v={data?.unknown_messages} tone="warn" />
          <Stat label="checksum errors" v={data?.checksum_errors} tone="warn" />
          <Stat label="findings" v={data?.findings} tone="warn" />
          {/* A panic must always read zero. One connection's failure is
              contained, but a non-zero count means a decoder hit something it
              could not handle and that is worth a capture. */}
          <Stat label="panics" v={data?.panics} tone="bad" />
        </div>
      </div>

      <LiveFeed />
    </>
  );
}

function Stat({
  label,
  v,
  tone,
}: {
  label: string;
  v: number | undefined;
  tone?: "warn" | "bad";
}) {
  const cls = v && tone ? tone : "";
  return (
    <div className="stat">
      <div className={`n ${cls}`}>{v ?? "—"}</div>
      <div className="k">{label}</div>
    </div>
  );
}
