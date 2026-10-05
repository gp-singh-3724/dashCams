package bus

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/protocol"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// Publisher errors.
var (
	// ErrPublisherClosed indicates a publish after the publisher was closed.
	ErrPublisherClosed = errors.New("bus: publisher closed")
	// ErrNoTenant indicates a message with no tenant, which cannot be routed
	// because the tenant is a subject token.
	ErrNoTenant = errors.New("bus: no tenant id")
)

// Publisher defaults.
const (
	defaultPublishQueueSize = 4096
	defaultPublishWorkers   = 4
	defaultPublishTimeout   = 5 * time.Second
	defaultDropLogInterval  = 30 * time.Second
)

// PublisherConfig configures a [Publisher].
type PublisherConfig struct {
	// NodeID identifies this gateway process. It is stamped on command
	// acknowledgements so a failure can be traced to one node.
	NodeID string
	// TenantID scopes messages whose source carries no tenant of its own.
	// Findings are the case that matters: the finding sink is handed a device
	// and a session, not a tenant, so without this a finding cannot be routed.
	TenantID canonical.TenantID
	// QueueSize bounds the outbound queue. Zero takes the default.
	//
	// This is the number that decides how long a broker outage is survivable
	// without loss, and it is bounded on purpose: memory spent holding events
	// for a broker that is not answering is memory not spent holding device
	// sockets.
	QueueSize int
	// Workers is the number of goroutines draining the queue. Zero takes the
	// default. More than one because a single worker makes the queue's drain
	// rate hostage to one round trip's latency.
	Workers int
	// PublishTimeout bounds one publish attempt. Zero takes the default. It is
	// what converts a hung broker into a drop rather than a stuck worker.
	PublishTimeout time.Duration
	// DropLogInterval rate-limits the dropped-message warning. Zero takes the
	// default. Rate-limited because the situation that produces drops produces
	// them at the fleet's entire event rate, and a log line each would cost
	// more than the outage.
	DropLogInterval time.Duration
	// Clock supplies time. Nil takes the system clock.
	Clock clock.Clock
	// Logger receives drop and failure warnings. Nil takes [slog.Default].
	Logger *slog.Logger
}

// PublisherStats is a snapshot of [Publisher] activity.
type PublisherStats struct {
	// Enqueued counts messages accepted onto the outbound queue.
	Enqueued int64
	// Delivered counts messages the bus accepted.
	Delivered int64
	// Dropped counts messages discarded because the queue was full. This is
	// the broker-health signal: a non-zero and rising value means telemetry is
	// being lost, and it is the number an alert should be written against.
	Dropped int64
	// Failed counts messages the bus rejected or that timed out.
	Failed int64
	// Rejected counts messages refused before enqueue: an unroutable event
	// kind, an identifier that cannot be a subject token, an encoding failure.
	// Unlike Dropped, these are defects rather than load.
	Rejected int64
	// Commands counts commands published to a node.
	Commands int64
	// Acks counts command acknowledgements published.
	Acks int64
}

// pubJob is one queued publish.
type pubJob struct {
	subject string
	payload []byte
	// what names the message class for logging: "event" or "finding".
	what string
}

// Publisher fans canonical events and protocol findings out onto the bus, and
// routes commands to the node holding a device's session.
//
// It implements the gateway's event and finding sinks. The two paths through it
// are deliberately different:
//
// Telemetry — events and findings — is asynchronous and lossy under load.
// [Publisher.Publish] encodes the message, puts it on a bounded queue, and
// returns; it never waits for the broker and never blocks. If the queue is full
// the message is dropped and counted. This is the property the whole design
// exists for: the goroutine calling Publish is the one reading a device's
// socket, and if it stalls, the device's TCP window closes, the device gives up,
// and a broker incident becomes a fleet-wide reconnect storm. Losing telemetry
// during an outage is bad; losing the fleet is worse, and the two are not
// comparable.
//
// Commands are synchronous and lossless. [Publisher.PublishCommand] waits for
// the broker and returns an error if it could not publish. Commands are rare,
// operator-initiated and audited: silently dropping one is not acceptable, and
// the caller is an API request handler that can afford to wait and report.
type Publisher struct {
	bus Bus
	cfg PublisherConfig

	// base is the publisher's lifetime context. Worker goroutines outlive any
	// single caller, so they derive their publish deadlines from this rather
	// than from whichever session goroutine happened to enqueue the message.
	base context.Context //nolint:containedctx // publisher lifetime, not a request

	mu     sync.RWMutex
	q      chan pubJob
	closed bool

	wg sync.WaitGroup

	dropLogMu   sync.Mutex
	lastDropLog time.Time
	// reportedDrops is the running total as of the last log line, so the next
	// one can report the interval rather than only the lifetime count.
	reportedDrops int64

	enqueued  atomic.Int64
	delivered atomic.Int64
	dropped   atomic.Int64
	failed    atomic.Int64
	rejected  atomic.Int64
	commands  atomic.Int64
	acks      atomic.Int64
}

// NewPublisher starts a publisher over b.
//
// ctx bounds the lifetime of the worker goroutines. Cancelling it makes
// in-flight publishes fail fast; it does not drain the queue, so a planned
// shutdown calls [Publisher.Close] instead.
func NewPublisher(ctx context.Context, b Bus, cfg PublisherConfig) (*Publisher, error) {
	if b == nil {
		return nil, errors.New("bus: publisher requires a bus")
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = defaultPublishQueueSize
	}
	if cfg.Workers <= 0 {
		cfg.Workers = defaultPublishWorkers
	}
	if cfg.PublishTimeout <= 0 {
		cfg.PublishTimeout = defaultPublishTimeout
	}
	if cfg.DropLogInterval <= 0 {
		cfg.DropLogInterval = defaultDropLogInterval
	}
	if cfg.Clock == nil {
		cfg.Clock = clock.System{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.TenantID == "" {
		return nil, fmt.Errorf("%w: publisher config", ErrNoTenant)
	}
	if err := validateTenant(string(cfg.TenantID)); err != nil {
		return nil, err
	}
	if err := ValidateToken("node id", cfg.NodeID); err != nil {
		return nil, err
	}

	p := &Publisher{
		bus:  b,
		cfg:  cfg,
		base: ctx,
		q:    make(chan pubJob, cfg.QueueSize),
	}
	p.wg.Add(cfg.Workers)
	for range cfg.Workers {
		// The workers deliberately do not inherit a caller's context; they
		// outlive every caller and derive their deadlines from p.base.
		go p.worker() //nolint:contextcheck // worker lifetime is the publisher's, not a request's
	}
	return p, nil
}

// Publish implements the gateway's event sink.
//
// It never blocks and never returns a transient error: a full queue is a
// counted drop, not a failure the caller can do anything about. The errors it
// does return are defects — an event that cannot be routed or encoded — which
// are worth logging because they will recur until the code is fixed.
//
// The caller's context is deliberately not consulted. The event that matters
// most is the disconnect published while a session is being torn down, which is
// exactly when that context is already cancelled.
func (p *Publisher) Publish(_ context.Context, ev canonical.Event) error {
	topic, err := TopicForEventKind(ev.Kind)
	if err != nil {
		p.rejected.Add(1)
		return err
	}
	tenant := ev.TenantID
	if tenant == "" {
		tenant = p.cfg.TenantID
	}
	subject, err := EventSubject(string(tenant), DeviceToken(ev.DeviceID), topic)
	if err != nil {
		p.rejected.Add(1)
		return err
	}
	payload, err := EncodeEvent(ev)
	if err != nil {
		p.rejected.Add(1)
		return err
	}
	return p.enqueue(subject, payload, "event")
}

// Record implements the gateway's finding sink.
//
// It has no error return, because the finding sink is called from frame decode
// where there is nothing sensible to do with one. A finding that cannot be
// routed is counted as rejected and logged.
func (p *Publisher) Record(ctx context.Context, deviceID, sessionID string, f protocol.Finding) {
	device := deviceID
	if device == "" {
		device = UnknownDeviceToken
	}
	subject, err := FindingSubject(string(p.cfg.TenantID), device)
	if err != nil {
		p.rejected.Add(1)
		p.cfg.Logger.WarnContext(ctx, "finding not routable",
			slog.String("device_id", deviceID),
			slog.String("session_id", sessionID),
			slog.String("error", err.Error()))
		return
	}
	env := NewFindingEnvelope(string(p.cfg.TenantID), device, sessionID, p.cfg.Clock.Now(), f)
	payload, err := EncodeFinding(env)
	if err != nil {
		p.rejected.Add(1)
		p.cfg.Logger.WarnContext(ctx, "finding not encodable",
			slog.String("device_id", deviceID),
			slog.String("error", err.Error()))
		return
	}
	// The only error here is the closed-publisher sentinel; a full queue is a
	// counted drop, not an error.
	if eerr := p.enqueue(subject, payload, "finding"); eerr != nil {
		p.cfg.Logger.WarnContext(ctx, "finding not published",
			slog.String("device_id", deviceID),
			slog.String("error", eerr.Error()))
	}
}

// PublishCommand routes a command to the gateway node holding the device's
// session.
//
// It blocks until the broker has accepted the message or ctx expires, and it
// does not use the bounded telemetry queue. The caller is an operator-facing
// request that can wait and must be told the truth: a command silently dropped
// on a full queue would be reported to the operator as sent, which for a
// destructive command is the worst possible outcome.
//
// Acceptance by the broker is not delivery to a device. It means the command
// reached the node's subject; whether that node still holds the session — and
// whether the device answered — is resolved by the acknowledgement.
func (p *Publisher) PublishCommand(ctx context.Context, nodeID string, cmd canonical.Command) error {
	subject, err := NodeCommandSubject(nodeID)
	if err != nil {
		p.rejected.Add(1)
		return err
	}
	if _, derr := canonical.ParseDeviceID(string(cmd.DeviceID)); derr != nil {
		p.rejected.Add(1)
		return fmt.Errorf("%w: command device id: %w", ErrInvalidSubject, derr)
	}
	payload, err := EncodeCommand(NewCommandEnvelope(nodeID, cmd))
	if err != nil {
		p.rejected.Add(1)
		return err
	}

	p.mu.RLock()
	closed := p.closed
	p.mu.RUnlock()
	if closed {
		return ErrPublisherClosed
	}

	if perr := p.bus.Publish(ctx, subject, payload); perr != nil {
		p.failed.Add(1)
		return fmt.Errorf("bus: publish command %s to %s: %w", cmd.ID, subject, perr)
	}
	p.commands.Add(1)
	p.delivered.Add(1)
	return nil
}

// PublishAck publishes a command outcome.
//
// Synchronous for the same reason as [Publisher.PublishCommand]: an outcome the
// issuer never sees leaves a command that looks pending forever, and a
// dispatcher that retries on that is a dispatcher that reboots a device twice.
func (p *Publisher) PublishAck(ctx context.Context, ack CommandAck) error {
	subject, err := CommandAckSubject(ack.DeviceID)
	if err != nil {
		p.rejected.Add(1)
		return err
	}
	payload, err := EncodeAck(ack)
	if err != nil {
		p.rejected.Add(1)
		return err
	}

	p.mu.RLock()
	closed := p.closed
	p.mu.RUnlock()
	if closed {
		return ErrPublisherClosed
	}

	if perr := p.bus.Publish(ctx, subject, payload); perr != nil {
		p.failed.Add(1)
		return fmt.Errorf("bus: publish ack %s: %w", ack.CommandID, perr)
	}
	p.acks.Add(1)
	p.delivered.Add(1)
	return nil
}

// enqueue places a message on the bounded queue without ever blocking.
//
// The read lock is held across the non-blocking send so that [Publisher.Close]
// cannot close the queue underneath an in-flight send. It is a read lock, so
// concurrent session goroutines do not serialise against each other.
func (p *Publisher) enqueue(subject string, payload []byte, what string) error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed {
		return ErrPublisherClosed
	}
	select {
	case p.q <- pubJob{subject: subject, payload: payload, what: what}:
		p.enqueued.Add(1)
		return nil
	default:
		p.dropped.Add(1)
		p.logDrop(subject, what)
		return nil
	}
}

// logDrop emits at most one warning per configured interval.
func (p *Publisher) logDrop(subject, what string) {
	now := p.cfg.Clock.Now()
	p.dropLogMu.Lock()
	if !p.lastDropLog.IsZero() && now.Sub(p.lastDropLog) < p.cfg.DropLogInterval {
		p.dropLogMu.Unlock()
		return
	}
	p.lastDropLog = now
	total := p.dropped.Load()
	since := total - p.reportedDrops
	p.reportedDrops = total
	p.dropLogMu.Unlock()

	// Both numbers, and the delta is the one that can be alarmed on.
	// dropped_total is a running counter that resets when a task is replaced,
	// so a metric filter summing it produces nonsense across a deploy; the
	// per-interval delta is what "how bad is it right now" actually needs. The
	// store's event sink and the archive already report this pair, and an
	// alarm keyed on their shape would silently miss the bus without it.
	p.cfg.Logger.WarnContext(p.base, "bus queue full, dropping",
		slog.String("subject", subject),
		slog.String("message_class", what),
		slog.Int64("dropped_since_last", since),
		slog.Int64("dropped_total", total))
}

// worker drains the queue onto the bus.
func (p *Publisher) worker() {
	defer p.wg.Done()
	for job := range p.q {
		p.deliver(job)
	}
}

// deliver performs one publish under its own deadline.
func (p *Publisher) deliver(job pubJob) {
	ctx, cancel := context.WithTimeout(p.base, p.cfg.PublishTimeout)
	defer cancel()

	if err := p.bus.Publish(ctx, job.subject, job.payload); err != nil {
		p.failed.Add(1)
		p.cfg.Logger.WarnContext(ctx, "bus publish failed",
			slog.String("subject", job.subject),
			slog.String("message_class", job.what),
			slog.String("error", err.Error()))
		return
	}
	p.delivered.Add(1)
}

// Close drains the queue and stops the workers.
//
// It stops accepting new messages first, so a caller still publishing during
// shutdown gets [ErrPublisherClosed] rather than a message that is accepted and
// then abandoned. If ctx expires before the queue is empty, whatever remains is
// lost and [ErrDrainTimeout] is returned.
func (p *Publisher) Close(ctx context.Context) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	close(p.q)
	p.mu.Unlock()

	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("%w: publisher: %w", ErrDrainTimeout, ctx.Err())
	}
}

// Stats returns a snapshot of publisher activity.
func (p *Publisher) Stats() PublisherStats {
	return PublisherStats{
		Enqueued:  p.enqueued.Load(),
		Delivered: p.delivered.Load(),
		Dropped:   p.dropped.Load(),
		Failed:    p.failed.Load(),
		Rejected:  p.rejected.Load(),
		Commands:  p.commands.Load(),
		Acks:      p.acks.Load(),
	}
}
