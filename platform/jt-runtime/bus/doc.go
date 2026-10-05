// Package bus is the gateway's event bus: NATS JetStream in production, an
// in-memory implementation everywhere else.
//
// It exists for two reasons, and the second one is the one that decides the
// platform's architecture.
//
// # Event fan-out
//
// Decoded canonical events are published once and consumed independently by the
// persister, the alarm processor, the console, and whatever is added next.
// Adding a consumer must never require a change to the gateway, because the
// gateway is the process holding thousands of live device sockets and is
// therefore the most expensive thing in the platform to redeploy.
//
// # Node-addressed command routing
//
// A device's TCP socket lives on exactly one gateway node. JT/T 808 is a
// long-lived connection protocol: the device dials in, authenticates, and keeps
// that socket open for days. A platform command — reboot, start a live stream,
// format the card — can only be delivered by writing to that one socket, on
// that one node.
//
// An operator clicking "reboot" in the console has no idea which node that is,
// and must not have to. Neither should the API server: making it look up the
// owning node and then make a direct RPC to it would reintroduce exactly the
// node-to-node topology the bus removes, and would break the moment a device
// reconnects to a different node mid-request.
//
// So commands are addressed to a node, not to a device:
//
//	cmd.node.<nodeID>
//
// The session registry on each node knows which devices it holds. Each node
// subscribes to its own command subject, and acts on a command only if the
// named device's session is local; otherwise it ignores it. The publisher's job
// is reduced to answering "which node holds this device?" — a lookup in shared
// session state — and the answer being briefly stale is survivable, because a
// node that no longer holds the session simply declines and the command times
// out and is retried, rather than being delivered to the wrong socket.
//
// This is what makes the gateway horizontally scalable. Without it, every
// command path would need to know the cluster topology, and adding a gateway
// node would be a change to every service that issues commands. With it,
// scaling the gateway is starting another process.
//
// # Subjects
//
//	evt.<tenant>.<imei>.location     position reports
//	evt.<tenant>.<imei>.alarm        alarms and tamper
//	evt.<tenant>.<imei>.health       device condition, operating status, media
//	evt.<tenant>.<imei>.lifecycle    session transitions
//	find.<tenant>.<imei>             protocol findings
//	cmd.node.<nodeID>                commands, addressed to a gateway node
//	cmd.ack.<imei>                   command outcomes
//
// Every subject is built by a function in this package and every component is
// validated, because a component containing a dot or a wildcard would silently
// widen a subscription across a tenant boundary. Nothing anywhere formats a
// subject inline.
//
// Two things about this scheme are worth knowing before building on it. Media
// announcements share the health subject: there is no evt.<tenant>.<imei>.media,
// because no consumer today wants media without the rest of a device's
// self-reported state. If one appears, adding the topic is a change here and a
// new subscription there, not a change to the gateway. And the acknowledgement
// subject carries no tenant token — it is keyed by device, because the issuer
// of a command cannot know which node will answer — so a tenant-scoped ack
// subscription filters on the payload rather than on the subject.
//
// # Durability is not uniform, on purpose
//
// Events, findings, and command acknowledgements are published to JetStream and
// consumed by durable consumers: a consumer that was down must be able to catch
// up, because losing a position report loses a vehicle's history.
//
// Commands are published to core NATS with no persistence. This asymmetry is
// deliberate. A command that was undeliverable because no node held the session
// must not be replayed to that node an hour later when the fleet has moved on;
// a stored-and-replayed "format storage" is how a card is wiped by a message
// nobody remembers sending. Command delivery is at-most-once by design, and the
// dispatcher's timeout-and-retry logic — which knows which commands are
// idempotent — is the only thing permitted to resend one.
//
// # Publishing never blocks ingest
//
// [Publisher] accepts events onto a bounded queue and returns immediately. If
// the queue is full — broker down, broker slow, a network partition — the event
// is dropped and counted, never queued without limit and never allowed to block
// the goroutine that is reading a device's socket. A broker outage degrades the
// platform to "no telemetry is being recorded"; it must never degrade it to
// "devices cannot report", because a device whose writes stall will drop the
// connection, reconnect in a storm, and turn a broker incident into a fleet
// incident.
//
// Command publishing is the opposite and is synchronous: commands are rare,
// operator-initiated, audited, and losing one silently is not acceptable.
package bus
