# Dashcam telematics platform

Two servers and their tooling for JT/T 808-2019 and JT/T 1078-2016 fleet
dashcams, built to be hosted in India behind an M2M private APN.

```
                    ┌─ SMS (out-of-band recovery) ─────────────┐
                    │                                          ▼
  device ──4G/APN──►│  jt-gateway :7808   control plane        │
                    │    register · auth · heartbeat · location │
                    │    commands · findings · canonical events │
                    │                    │                      │
                    │       0x9101 names the media address      │
                    │                    ▼                      │
                    └─►│  jt-media :1078   media plane          │
                          reassemble · frame · mux              │
                          HTTP-FLV / fMP4  :8080 ──► console
```

## Why the two planes are separate services

They have opposite resource profiles and must scale independently.

| | control plane | media plane |
|---|---|---|
| Connections | tens of thousands, persistent, idle | tens, transient, saturated |
| Traffic | ~200 bytes per device per 10–30 s | 0.5–4 Mbit/s per active stream |
| Bottleneck | file descriptors, per-connection memory | CPU and egress bandwidth |
| Scales on | **connection count, not CPU** | concurrent viewers |

A gateway serving 100k devices carries about 2 MB/s in total. CPU sits near
zero while descriptors are the real ceiling — so autoscaling on CPU would never
trigger until the process fell over.

## Layout

```
jt-protocol/   the crown jewels: framing, header, 41 message types,
               1078 packet/reassembly/AU framing, device profiles,
               the canonical model. No I/O, no clock, no logging —
               which is what makes it exhaustively fuzzable.
jt-runtime/    shared infrastructure both servers run on: the injectable
               clock, the NATS/in-memory event bus, and the object-store
               seam. Nothing protocol-specific lives here.
jt-gateway/    JT/T 808 control plane: transport, sessions, handler,
               command dispatch, subpackage reassembly, operator API,
               raw-frame archive.
jt-media/      JT/T 1078 media plane: ingest, stream registry, hub, muxers,
               recording, bus feed.
jt-tools/      jtdump (packet inspector) and the fleet simulator.
console/       Next.js debugging console.
testdata/      device profiles and the packet-capture corpus.
```

Five Go modules joined by a `go.work` workspace, so cross-module refactoring
works while the media plane stays separately ownable and deployable.

`jt-runtime` exists because the two servers were duplicating it. Both had their
own copy of the clock, and the copies drifted far enough that the same
`Reset`-after-fire bug had to be found and fixed twice, months apart. The bus
moved there when the media plane needed to publish, and the object-store seam
when the media plane needed to record — the same shape the gateway already used
to archive raw frames.

## Running it

```bash
task check                      # the full gate: fmt, vet, lint, race tests, coverage
task up                         # docker compose: postgres, redis, nats, minio, both servers

# or without docker:
cd jt-gateway && go run ./cmd/gateway -addr :7808 -profiles ../testdata/profiles
cd jt-tools   && go run ./cmd/simulator -addr 127.0.0.1:7808 -devices 200
cd console    && npm run dev    # http://localhost:3000
```

The gateway above runs with **no persistence and an in-process event bus**, which
is the right shape for a bring-up rig: no dependencies, and it says so at
startup. Add the two dependencies when you want state to survive a restart:

```bash
go run ./cmd/gateway -addr :7808 -profiles ../testdata/profiles \
  -dsn "postgres://platform:platform@localhost:5432/platform?sslmode=disable" \
  -nats nats://localhost:4222 -node-id gateway-1
```

`-dsn` is not optional in production. A JT/T 808 device registers exactly once
in its life, stores the authentication code in flash, and replays it forever; it
never asks again. Running without `-dsn` means that code lives only in memory, so
a restart strands the entire fleet with no remote way to re-register it. The
gateway logs a warning naming that consequence when it starts without one.
Migrations are applied at startup (`-migrate=false` to skip).

In a container, pass the DSN through the environment instead:
`-dsn-env GATEWAY_DSN`. A DSN carries the database password, and a flag value is
not a private place to put one — it shows up in the process argument list and in
the orchestrator's task definition. The two flags are mutually exclusive and the
gateway refuses to start if the named variable is missing or empty, because
silently falling back to no persistence is the unrecoverable case.

The operator API is unauthenticated by default, which is right for a rig on a
laptop and wrong everywhere else. Set `-api-token` and give the console the same
value as `NEXT_PUBLIC_GATEWAY_API_TOKEN`. One wrinkle worth knowing: the browser
EventSource API cannot send request headers, so the live event stream — and only
that route — also accepts the token as an `access_token` query parameter. That
keeps a query token from reaching the frame endpoints, which can disclose
credentials.

The packet inspector can show a device's authentication code in the clear, and
that is off unless you pass `-allow-credential-reveal`. The API has no
authentication of its own, and the code is written to the device's flash once
and never reissued, so reaching the port must not be enough to read it. With the
flag set, a reveal is masked until asked for explicitly, recorded in the
hash-chained audit log when a database is configured, and refused outright if
that record cannot be written.

The media node serves live streams and, when told to, records them:

```bash
cd jt-media && go run ./cmd/media -ingest-addr :1078 -http :8080 \
  -nats nats://localhost:4222 -advertise-host 10.0.0.10 \
  -record-dir ./recordings -record-all
```

Recording is **opt-in per stream** — continuously recording every channel of
every device is an enormous bill for footage nobody watches, so the recorder is
a mechanism with no policy of its own. `-record-all` is the policy a bring-up rig
or a test fleet wants; in production something decides per stream. Each segment
is a standalone fragmented MP4, playable without the ones around it, and rolls on
`-record-segment-duration` or `-record-segment-bytes`.

`-nats` is what makes the media plane visible: it publishes stream lifecycle and
which node holds each stream, so the gateway can name a media address in its
`0x9101` live-video command without being told the topology.

### Integration tests

Both suites are behind the `integration` build tag and skip unless pointed at a
real dependency, so `task check` never needs either.

```bash
# Postgres + PostGIS. Any 16+ with the postgis extension available.
PLATFORM_TEST_DSN="postgres://platform@127.0.0.1:5432/platform?sslmode=disable" \
  go test -tags integration -race ./internal/store/     # from jt-gateway

# NATS with JetStream. Use a throwaway broker, not one a gateway is pointed at:
# these tests claim the platform-wide subjects, and JetStream refuses two
# streams over the same subjects, so a shared broker fails by construction.
nats-server -js -sd "$(mktemp -d)" &
PLATFORM_NATS_URL=nats://127.0.0.1:4222 \
  go test -tags integration -race ./bus/                # from jt-runtime
```

`jtdump` is the tool to reach for first when a real device arrives:

```bash
jtdump decode  -hex 7e0200...7e     # one frame, every field with byte offsets
jtdump stream  -file capture.bin    # split a raw TCP capture into frames
jtdump summary -file capture.bin    # the shape of the 72-hour audit report
```

## The design decision that matters most

**The three requirement documents specify none of the protocol bindings.** They
name JT/T 808-2019 and JT/T 1078-2016 and then define no message identifiers for
the eleven SMS commands, no SMS syntax, no logical channel numbering, no alarm
bit assignments, no bitrate range, no timestamp timezone, and no statement of
whether the 1078 media header carries a six- or ten-byte terminal identifier.

So none of it is a constant in Go. Every vendor-variable binding lives in a
versioned **device profile** (`testdata/profiles/`), validated on load and
evidenced by a packet capture. When the vendor finally answers a question, the
answer is a profile edit and a test fixture — not a code change. When a second
vendor appears, it is a new profile.

Two consequences worth knowing before reading the code:

- **Nothing is ever silently dropped.** An unknown message id, an unmapped alarm
  bit, an undocumented TLV, a bad checksum — each becomes a *finding*, is
  preserved with its bytes, and is still acknowledged so the device does not
  retransmit forever. The aggregate of findings is, in effect, the list of
  bindings the vendor never supplied.
- **The baseline profiles contain no vendor guesses.** `profile diff` between a
  vendor profile and its baseline is therefore an exact, generated list of what
  is undocumented — an engineering artefact and a commercial one at once.

## Open questions for the vendor

Each is a one-line answer that decides whether a parser is correct. All are
absorbed as profile configuration until answered, and every one must be verified
against a capture rather than taken on the vendor's word.

1. **Media header terminal-ID width** — BCD[6] per 1078-2016, or BCD[10] per
   808-2019? A 15-digit IMEI cannot fit BCD[6]. The wrong choice desynchronises
   the media parser on the first packet. `packet.Probe` resolves it empirically.
2. **Timestamp timezone** — UTC+8 hardcoded, or configurable? 2.5 hours of skew
   on every trip and every alarm if wrong, and it fails silently.
3. **Logical channel numbering** — which number is front, rear, cabin? The
   Front+Rear document contradicts itself on this.
4. **ADAS/DSM dialect** — Su-biao (T/JSATL12), Yue-biao (T/GDRTA002), or
   proprietary `0x0900` pass-through? Front+Cabin requires DMS status with no
   alert taxonomy defined anywhere.
5. **SMS dictionary** — syntax, auth scheme, response format, rate limits for
   all eleven commands. An unauthenticated "format SD" lets anyone who learns an
   MSISDN wipe fleet evidence.
6. **808-2013 vs 2019 header acceptance** — do we accept both?
7. **Alarm bitmask mapping** — collision, G-sensor and SOS into the 0x0200
   alarm word.
8. **Locked-clip semantics** — are collision-locked clips reported to the
   platform at all? Does Format SD erase them? If they accumulate they will
   eventually block loop recording with nothing to indicate why.
9. **Does firmware accept a DNS hostname**, or only a dotted quad? If only an
   IP, the gateway's address is effectively burned into every device shipped,
   and changing it means recovering the fleet one SMS at a time.

The requirement documents also carry an internal contradiction, identically in
all three: §2 mandates −20 °C…+85 °C while the specification table says
−25 °C…+70 °C.

## Security posture

Neither protocol has transport security. JT/T 808 defines plaintext TCP, the
authentication code is an unrotatable bearer token replayed in the clear on
every reconnect, and a device asserts its own identity — an IMEI, which is
public and trivially spoofable.

The private M2M APN is what actually secures this path; the protocol does not.
The gateway is built accordingly: identity is untrusted until a credential backs
it, the credential store is the one piece of state that must never be lost, and
`deviceauth` is an interface so that manufacturing-line key injection is a
configuration change rather than a rewrite.

## Quality gate

`task check` runs everything CI runs. The lint configuration encodes
architecture rather than style, so a failure usually means a design rule was
broken:

- **`depguard`** — `jt-protocol` may not import `net`, `os`, `database/sql` or
  any logger; the gateway and media planes may not import each other. Module
  boundaries as build failures.
- **`exhaustive`** — enum switches over canonical alarms, events and commands
  must be complete, so adding an AIS-140 alarm breaks the build rather than
  being silently ignored.
- **`forbidigo`** — no `time.Now` outside a clock package, which is what makes
  dispatch timeouts and session reaping deterministic under test rather than
  flaky.

Every protocol parser carries a fuzz target. Devices share an APN and can send
anything; a panic in a decoder is an outage for every session on that node.
