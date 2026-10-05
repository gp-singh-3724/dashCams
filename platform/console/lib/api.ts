// Client for the gateway's operator API.
//
// The console is a debugging surface, not a product UI: its job is to make what
// the gateway is seeing legible so a protocol deviation can be caught in an
// afternoon instead of a quarter. Everything here is read-only — commands go
// through the dispatch path, which carries audit and confirmation semantics
// this client deliberately does not.

export const GATEWAY_API =
  process.env.NEXT_PUBLIC_GATEWAY_API ?? "http://localhost:7809";

export type DeviceView = {
  device_id: string;
  claimed_id: string;
  session_id: string;
  state: string;
  remote: string;
  profile_id?: string;
  variant?: string;
  opened_at: string;
  last_seen: string;
  idle_seconds: number;
};

export type WireEvent = {
  kind: string;
  device_id: string;
  tenant_id?: string;
  profile_id?: string;
  occurred_at?: string;
  received_at: string;
  clock_skew_seconds: number;
  sequence: number;
  lat?: number;
  lon?: number;
  speed_kph?: number;
  heading?: number;
  fixed?: boolean;
  alarms?: string[];
  transition?: string;
  unknown_tlvs?: number;
};

export type FindingRecord = {
  at: string;
  device_id?: string;
  session_id: string;
  kind: string;
  key: string;
  detail: string;
  offset: number;
  count: number;
};

/**
 * An HTTP failure that kept its status code.
 *
 * The status is what callers actually branch on. The media plane in particular
 * distinguishes "404, this device is simply not streaming" from "the media
 * server is unreachable", and those must not both collapse into one string.
 */
export class ApiError extends Error {
  readonly status: number;
  /** The server's own explanation, when it sent a JSON problem body. */
  readonly detail?: string;

  constructor(status: number, message: string, detail?: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

/**
 * Fetches JSON from an absolute or same-origin URL.
 *
 * Both the gateway and the media server answer failures with a JSON body, so
 * the body is read for a detail string before the response is discarded; the
 * detail is the difference between "415" and "flv cannot carry h265".
 */
/**
 * The operator API's bearer token, when the gateway is started with one.
 *
 * This is NEXT_PUBLIC_, so it is compiled into the browser bundle and is
 * readable by anyone who can load the console. That is acceptable only because
 * the console and the gateway API both sit inside the operator network — the
 * token keeps the API off the open port, it does not make the console itself a
 * trust boundary. Do not reuse it for anything that faces the public internet.
 */
const API_TOKEN = process.env.NEXT_PUBLIC_GATEWAY_API_TOKEN ?? "";

/** {@link GATEWAY_API} without a trailing slash, for prefix comparison. */
const GATEWAY_BASE = GATEWAY_API.replace(/\/+$/, "");

/**
 * Reports whether a URL addresses the gateway's operator API.
 *
 * This is the boundary the bearer token may not cross. The media server is a
 * separate process with its own trust boundary, its own operators and its own
 * access log, and the console polls it every three seconds — a token attached
 * to those requests is a gateway credential written into another service's logs
 * hundreds of times an hour, for no benefit at all, since the media server does
 * not authenticate.
 *
 * An empty {@link GATEWAY_API} means the gateway is same-origin at the root, in
 * which case a prefix test would match every URL including the media server's.
 * Every gateway route this client uses lives under /api/, so that is the test
 * in that case; a path-based split is the only thing that can distinguish the
 * two services when they share an origin.
 */
export function isGatewayURL(url: string): boolean {
  if (GATEWAY_BASE === "") return url.startsWith("/api/");
  return (
    url === GATEWAY_BASE ||
    url.startsWith(`${GATEWAY_BASE}/`) ||
    url.startsWith(`${GATEWAY_BASE}?`)
  );
}

/**
 * Request headers carrying the bearer token for a gateway URL.
 *
 * The URL is required rather than optional: a default of "attach it" is exactly
 * how the token reached the media server, and a caller that forgets to pass a
 * URL should get no token rather than every token.
 */
export function authHeaders(url: string): HeadersInit | undefined {
  if (API_TOKEN === "" || !isGatewayURL(url)) return undefined;
  return { Authorization: `Bearer ${API_TOKEN}` };
}

/**
 * Adds the token to an SSE subscription's query string.
 *
 * EventSource cannot set request headers, so the event stream is the one route
 * that accepts the token as a query parameter. The gateway confines that
 * exception to this path, so the same trick cannot reach the frame endpoints
 * that can disclose credentials.
 */
function withStreamToken(params: URLSearchParams): URLSearchParams {
  if (API_TOKEN !== "") params.set("access_token", API_TOKEN);
  return params;
}

export async function fetchJSON<T>(
  url: string,
  signal?: AbortSignal,
): Promise<T> {
  const res = await fetch(url, {
    signal,
    cache: "no-store",
    headers: authHeaders(url),
  });
  if (!res.ok) {
    throw new ApiError(
      res.status,
      `${url}: ${res.status} ${res.statusText}`,
      await problemDetail(res),
    );
  }
  return (await res.json()) as T;
}

/** Reads the `detail` (or `error`) field of a JSON problem body, if there is one. */
async function problemDetail(res: Response): Promise<string | undefined> {
  try {
    const body: unknown = await res.json();
    if (body === null || typeof body !== "object") return undefined;
    const rec = body as Record<string, unknown>;
    const detail = rec.detail ?? rec.error;
    return typeof detail === "string" ? detail : undefined;
  } catch {
    // A non-JSON error body is not itself an error worth reporting; the status
    // line already says what happened.
    return undefined;
  }
}

function getJSON<T>(path: string, signal?: AbortSignal): Promise<T> {
  return fetchJSON<T>(`${GATEWAY_API}${path}`, signal);
}

export function fetchDevices(signal?: AbortSignal) {
  return getJSON<{ count: number; devices: DeviceView[] }>(
    "/api/v1/devices",
    signal,
  );
}

export function fetchFindings(signal?: AbortSignal) {
  return getJSON<{
    recent: FindingRecord[];
    by_key: Record<string, number>;
    total: number;
  }>("/api/v1/findings", signal);
}

export function fetchStats(signal?: AbortSignal) {
  return getJSON<Record<string, number>>("/api/v1/stats", signal);
}

/**
 * Subscribes to the live event feed.
 *
 * EventSource rather than a websocket: the console only consumes, and
 * EventSource reconnects on its own after a drop — which matters because the
 * gateway is restarted constantly during bring-up and nobody should have to
 * reload a tab to keep watching.
 *
 * `onStatus` reports whether the stream is actually attached, exactly as
 * {@link subscribeFrames} does. Without it a caller can only know that it asked
 * for a subscription, not that it got one — and a feed that never connected
 * looks identical to a fleet that has gone quiet, which are opposite problems.
 */
export function subscribeEvents(
  onEvent: (ev: WireEvent) => void,
  opts: {
    kinds?: string[];
    device?: string;
    onStatus?: (live: boolean) => void;
  } = {},
): () => void {
  const params = new URLSearchParams();
  if (opts.kinds?.length) params.set("kinds", opts.kinds.join(","));
  if (opts.device) params.set("device", opts.device);
  withStreamToken(params);

  const url = `${GATEWAY_API}/api/v1/stream${
    params.toString() ? `?${params}` : ""
  }`;
  const src = new EventSource(url);

  src.addEventListener("open", () => opts.onStatus?.(true));
  // EventSource reconnects on its own, so an error is a gap rather than an end;
  // report it as not-live and let it come back.
  src.addEventListener("error", () => opts.onStatus?.(false));

  const handler = (e: MessageEvent<string>) => {
    try {
      onEvent(JSON.parse(e.data) as WireEvent);
    } catch {
      // A malformed frame from our own API is not worth tearing the stream
      // down for; skip it and keep watching.
    }
  };

  // The gateway names each SSE event after its canonical kind, so every kind
  // needs its own listener; the default `message` handler never fires.
  for (const kind of [
    "position",
    "alarm",
    "status",
    "media",
    "health",
    "tamper",
    "lifecycle",
  ]) {
    src.addEventListener(kind, handler as EventListener);
  }

  return () => {
    src.close();
    opts.onStatus?.(false);
  };
}

// ---------------------------------------------------------------------------
// Packet capture
//
// The capture ring is the raw tier below the decoded event feed: whole frames,
// escaped exactly as they crossed the wire, with the decoder's own field trace
// beside them. It is off by default because it retains payloads — including the
// terminal's authentication code — and nobody should be recording those by
// accident.
// ---------------------------------------------------------------------------

/** One decoded field, located in the *unescaped* frame payload. See lib/hex.ts. */
export type FrameField = {
  name: string;
  offset: number;
  length: number;
  type: string;
  value: string;
  /**
   * Set on a field the gateway treats as a credential. Its value arrives
   * redacted and the console keeps it that way until a deliberate reveal —
   * which also unmasks the bytes it occupies in the hex dump, because a dump is
   * exactly as screenshot-able as a table.
   */
  sensitive: boolean;
};

/** A protocol deviation the decoder noticed, anchored at a payload offset. */
export type FrameFinding = {
  key: string;
  detail: string;
  offset: number;
};

/** `in` is device to gateway; `out` is gateway to device. */
export type FrameDirection = "in" | "out";

export type CapturedFrame = {
  seq: number;
  sessionId: string;
  direction: FrameDirection;
  at: string;
  msgId: number;
  msgName: string;
  serial: number;
  terminalId: string;
  version: number;
  lengthBytes: number;
  /** The escaped bytes as captured, delimiters included. */
  hex: string;
  /** Empty when the frame decoded cleanly. */
  decodeError: string;
  fields: FrameField[];
  findings: FrameFinding[];
};

export type FramesResponse = {
  frames: CapturedFrame[];
  /** Frames the ring discarded because capture outran its buffer. */
  dropped: number;
  /** Frames captured for this device since capture was enabled. */
  captured: number;
  /**
   * Whether the gateway is capturing this device right now.
   *
   * Server state, not tab state. The gateway sends it precisely so the toggle
   * shows what the process is doing rather than what this browser last asked
   * for — the two diverge as soon as a second operator opens the console, or
   * the gateway restarts with capture off.
   */
  capture: boolean;
  /**
   * Whether capture is on globally, for every device.
   *
   * Needed to explain the screen: frames accumulate with the per-device toggle
   * off when the process was started with global capture on, and there is no
   * endpoint to turn that off — it is a memory and privacy decision made by
   * whoever runs the gateway, not by a console button.
   */
  capture_global: boolean;
};

/** The shape as it actually arrives, before the gaps are filled. */
type RawFrame = Partial<Omit<CapturedFrame, "fields" | "findings">> & {
  fields?: FrameField[] | null;
  findings?: FrameFinding[] | null;
};

/**
 * Fills the holes a JSON encoder leaves.
 *
 * Go marshals a nil slice as `null` rather than `[]`, and the frames that carry
 * no fields at all are precisely the ones worth looking at — an undecodable
 * frame has nothing to trace. Filling that in once here keeps every component
 * from having to know it.
 */
export function normaliseFrame(raw: RawFrame): CapturedFrame {
  return {
    seq: raw.seq ?? 0,
    sessionId: raw.sessionId ?? "",
    direction: raw.direction === "out" ? "out" : "in",
    at: raw.at ?? "",
    msgId: raw.msgId ?? 0,
    msgName: raw.msgName ?? "",
    serial: raw.serial ?? 0,
    terminalId: raw.terminalId ?? "",
    version: raw.version ?? 0,
    lengthBytes: raw.lengthBytes ?? 0,
    hex: raw.hex ?? "",
    decodeError: raw.decodeError ?? "",
    fields: raw.fields ?? [],
    findings: raw.findings ?? [],
  };
}

export async function fetchFrames(
  imei: string,
  limit = 100,
  signal?: AbortSignal,
  reveal = false,
): Promise<FramesResponse> {
  // reveal is a server-side decision, not a client-side one: sensitive values
  // arrive redacted and the only way to see them is to ask for them again and
  // have the gateway record that it happened. A console that "revealed" a value
  // it already held would be showing the redaction, not the credential.
  const res = await getJSON<Partial<FramesResponse> & { frames?: RawFrame[] }>(
    `/api/v1/devices/${encodeURIComponent(imei)}/frames?limit=${limit}` +
      (reveal ? "&reveal=1" : ""),
    signal,
  );
  return {
    frames: (res.frames ?? []).map(normaliseFrame),
    dropped: res.dropped ?? 0,
    captured: res.captured ?? 0,
    // Defaulting to false rather than true: a gateway build that does not
    // report capture state should read as "off", so the console understates
    // what is being recorded rather than overstating it.
    capture: res.capture ?? false,
    capture_global: res.capture_global ?? false,
  };
}

/**
 * Turns frame capture on or off for one device.
 *
 * The only write in this client. It is here rather than on the dispatch path
 * because it changes what the gateway records about a device, not what the
 * device is told to do — no command reaches the vehicle.
 */
export async function setCapture(
  imei: string,
  enabled: boolean,
  signal?: AbortSignal,
): Promise<void> {
  const url = `${GATEWAY_API}/api/v1/devices/${encodeURIComponent(imei)}/capture`;
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...authHeaders(url) },
    body: JSON.stringify({ enabled }),
    signal,
    cache: "no-store",
  });
  if (!res.ok) {
    throw new ApiError(
      res.status,
      `${url}: ${res.status} ${res.statusText}`,
      await problemDetail(res),
    );
  }
}

/**
 * Subscribes to captured frames on the existing event stream.
 *
 * Frames ride the same SSE endpoint as decoded events under their own event
 * name, so a tab watching frames costs no extra connection. `onStatus` is
 * surfaced because an inspector that has silently lost its stream looks
 * identical to a device that has gone quiet, and those need different reactions.
 */
export function subscribeFrames(
  onFrame: (f: CapturedFrame) => void,
  opts: { device?: string; onStatus?: (live: boolean) => void } = {},
): () => void {
  const params = new URLSearchParams();
  if (opts.device) params.set("device", opts.device);
  withStreamToken(params);

  const url = `${GATEWAY_API}/api/v1/stream${
    params.toString() ? `?${params}` : ""
  }`;
  const src = new EventSource(url);

  src.addEventListener("open", () => opts.onStatus?.(true));
  // EventSource reconnects on its own, so an error is a gap rather than an end;
  // report it as not-live and let it come back.
  src.addEventListener("error", () => opts.onStatus?.(false));
  src.addEventListener("frame", ((e: MessageEvent<string>) => {
    try {
      onFrame(normaliseFrame(JSON.parse(e.data) as RawFrame));
    } catch {
      // One unparseable payload is not worth tearing the stream down for.
    }
  }) as EventListener);

  return () => {
    src.close();
    opts.onStatus?.(false);
  };
}

/**
 * Reports whether a streamed frame belongs to the selected device.
 *
 * The stream carries a `device` filter, but frames are captured below the layer
 * that knows a device id — a frame that failed to decode has no identity at all
 * — so the filter cannot be trusted to have applied to them. Matching here on
 * both signals the frame does carry keeps another device's traffic out of the
 * list without dropping this device's broken frames, which are the ones the
 * page exists for.
 *
 * The terminal id is BCD and zero-padded to the header's fixed width, so
 * "000861234567890123" and the IMEI "861234567890123" are the same device.
 */
export function frameBelongsTo(
  frame: CapturedFrame,
  device: { imei: string; sessionId?: string },
): boolean {
  if (frame.terminalId !== "") {
    return stripLeadingZeros(frame.terminalId) === stripLeadingZeros(device.imei);
  }
  return device.sessionId !== undefined && frame.sessionId === device.sessionId;
}

function stripLeadingZeros(s: string): string {
  return s.replace(/^0+(?=.)/, "");
}
