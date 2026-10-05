// Package busfeed makes the media plane a participant on the event bus.
//
// Until this package existed the media node published nothing. The console
// discovered live streams by polling GET /streams on one node it happened to
// know the address of, and the gateway — which has to name a media address
// inside a JT/T 808 0x9101 live-video command — had no way to learn which node
// was holding a stream, or whether one was live at all. Both of those are
// "which node holds this?" questions, and the bus already answers exactly that
// class of question for device sessions (see the node-addressed routing section
// of the bus package documentation). This package answers it for streams.
//
// # Why it polls the hub
//
// [hub.Hub] has no event callback. It exposes Streams() and Len(), and that is
// deliberate rather than an omission to be fixed here: a callback fired from
// inside the hub would run on whichever goroutine caused the transition, and
// the goroutine that creates a stream is the ingest read loop for a device's
// media socket. Handing that goroutine a bus publish — a network round trip to
// a broker that may be slow, partitioned or down — puts broker latency directly
// on the ingest path, which is the one path in the media plane that must never
// stall. A device whose media socket is not being read stops sending, drops the
// connection and redials, so a broker incident would become a fleet incident.
//
// Polling has none of that coupling. The Feed reads a snapshot under the hub's
// read lock, releases it, and does all of its work — diffing, encoding,
// publishing — on its own goroutine. The cost is latency: a transition is
// announced up to one tick late. That is acceptable because streams change on
// the order of seconds. A live-video session begins when an operator clicks a
// button and lasts for minutes; a device reconnect takes seconds. Nothing
// downstream — not the console's stream list, not the gateway's choice of a
// media address for 0x9101 — is improved by learning about it two seconds
// sooner, and none of it is correct only if it learns instantly.
//
// The diff is also self-healing in a way a callback is not. If the broker is
// unreachable, a transition that could not be published is simply not committed
// to the Feed's last-published state, so the next tick derives it again from a
// fresh snapshot and retries. A callback that fired once into a dead broker
// would have lost the transition permanently.
//
// # Subjects
//
// Stream lifecycle is published to
//
//	evt.<tenant>.<imei>.media
//
// built by [bus.EventSubject], with the tenant, the device and the topic all
// validated by the bus's own token rules. This is not a parallel naming scheme:
// it is the topic the bus package documentation already anticipates under
// "Subjects", where it notes that media announcements share the health topic
// only because no consumer wanted media on its own, and that when one appears
// the change is a new topic here and a new subscription there. That consumer
// has now appeared. [bus.EventTopicMedia] holds the constant, and it belongs in
// the bus package next to the other topics as soon as somebody is editing that
// module; it is defined here so the media plane does not need a lockstep change
// to a shared module to start publishing.
//
// A stream whose terminal identifier is not a routable device token — an orphan
// from a device that sent something that is not an IMEI — is never published.
// It is counted in [Stats.Rejected] and logged once, and the Feed then stays
// silent about that stream for its whole life, including its end. Publishing it
// would mean either an unroutable subject or, far worse, a subject token
// containing a dot or a wildcard, which in NATS silently widens a subscription
// across a tenant boundary.
//
// # Node identity
//
// Every envelope carries the node that holds the stream, because "where do I
// fetch this stream from" is unanswerable without it and is the entire reason
// the gateway needs these messages. [NodeToken] derives the identifier the same
// way the gateway does — hostnames contain dots, dots are subject separators —
// and the advertised ingest address and delivery base URL ride alongside it so
// a consumer gets a usable address rather than a name it must resolve through
// some other registry.
//
// # Nothing here can block ingest or delivery
//
// All publishing happens on the Feed's single goroutine, which sits on no frame
// path: it holds the hub's read lock only for the duration of a snapshot copy,
// and it touches no subscriber queue and no socket. Publishes are therefore
// synchronous, bounded by [Config.PublishTimeout], with no queue of the Feed's
// own. That is the deliberate opposite of [bus.Publisher], which needs a
// bounded queue and a drop counter precisely because its callers are the
// gateway's session goroutines. Here there is nothing to protect — a stalled
// publish stalls only the Feed — so a queue would add a second failure mode and
// a memory bound in exchange for nothing. [bus.Publisher] itself is not usable
// for this traffic in any case: it accepts canonical events and protocol
// findings, not an arbitrary subject and payload.
package busfeed
