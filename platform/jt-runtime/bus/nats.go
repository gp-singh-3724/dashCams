package bus

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// NATS transport defaults.
const (
	// defaultReconnectBufSize bounds what the NATS client buffers locally while
	// disconnected. Without a bound, a broker outage turns every publish into
	// resident memory in the one process that must not run out of it, and the
	// gateway dies of the outage rather than degrading through it.
	defaultReconnectBufSize = 8 << 20 // 8 MiB
	defaultReconnectWait    = 2 * time.Second
	defaultConnectTimeout   = 5 * time.Second
	defaultStreamMaxAge     = 72 * time.Hour
	defaultMaxAckPending    = 512
	// defaultPendingMsgLimit bounds a core-NATS subscription's client-side
	// backlog. Exceeding it makes the client report a slow consumer and drop,
	// which is the correct outcome: commands are at-most-once, and a backlog
	// of stale ones is worth less than the memory holding it.
	defaultPendingMsgLimit  = 4096
	defaultPendingByteLimit = 32 << 20 // 32 MiB
)

// StreamSpec declares a JetStream stream the gateway depends on.
type StreamSpec struct {
	Name     string
	Subjects []string
}

// DefaultStreams returns the streams the platform expects.
//
// Commands are absent on purpose: they are core NATS with no persistence, so
// that an undeliverable command expires instead of being replayed later to a
// node that no longer holds the device's socket.
func DefaultStreams() []StreamSpec {
	return []StreamSpec{
		{Name: StreamEvents, Subjects: []string{SubjectAllEvents}},
		{Name: StreamFindings, Subjects: []string{SubjectAllFindings}},
		{Name: StreamCommandAcks, Subjects: []string{SubjectAllCommandAcks}},
	}
}

// NATSConfig configures a [NATSBus].
type NATSConfig struct {
	// URL is the NATS server URL, or a comma-separated cluster list.
	URL string
	// Name identifies this connection in the server's monitoring endpoints.
	// Use the node id: an anonymous connection is useless during an incident.
	Name string
	// ConnectTimeout bounds the initial connection. Zero takes the default.
	ConnectTimeout time.Duration
	// ReconnectWait is the delay between reconnect attempts. Zero takes the
	// default.
	ReconnectWait time.Duration
	// MaxReconnects bounds reconnect attempts. Zero means unlimited, which is
	// what a gateway wants: it must reattach to the bus whenever the bus comes
	// back, without being restarted.
	MaxReconnects int
	// ReconnectBufSize bounds bytes buffered locally while disconnected. Zero
	// takes the default; negative disables buffering entirely.
	ReconnectBufSize int
	// Streams declares the streams to create or update. Nil takes
	// [DefaultStreams]. Empty skips stream management entirely, which is what a
	// process that only consumes should do.
	Streams []StreamSpec
	// StreamMaxAge bounds how long a stream retains messages. Zero takes the
	// default.
	StreamMaxAge time.Duration
	// StreamMaxBytes bounds a stream's size. Zero leaves it unbounded, which is
	// the server's default and should be set in any real deployment.
	StreamMaxBytes int64
	// StreamReplicas is the replication factor. Zero means one.
	StreamReplicas int
	// Logger receives connection lifecycle events. Nil takes [slog.Default].
	Logger *slog.Logger
}

// NATSBus is the production [Bus].
//
// It routes by subject root: events, findings and acknowledgements go to
// JetStream and are consumed by durable consumers; commands go to core NATS and
// are consumed ephemerally. See the package doc for why that asymmetry is the
// correct one and not an oversight.
type NATSBus struct {
	nc  *nats.Conn
	js  jetstream.JetStream
	cfg NATSConfig

	// closed is signalled by the connection's closed handler, so Drain can wait
	// for the client to finish rather than poll it.
	closedCh chan struct{}

	mu     sync.Mutex
	subs   []*natsSub
	closed bool
}

// Connect dials NATS and returns a bus.
//
// It does not fail when the broker is unreachable at start-up. A gateway that
// refuses to boot without a bus is a gateway that cannot accept device
// connections during a broker incident, which inverts the dependency: devices
// reporting matters more than the platform recording it.
func Connect(ctx context.Context, cfg NATSConfig) (*NATSBus, error) {
	if cfg.URL == "" {
		return nil, fmt.Errorf("%w: no url", ErrNotConnected)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = defaultConnectTimeout
	}
	if cfg.ReconnectWait <= 0 {
		cfg.ReconnectWait = defaultReconnectWait
	}
	if cfg.ReconnectBufSize == 0 {
		cfg.ReconnectBufSize = defaultReconnectBufSize
	}
	if cfg.MaxReconnects == 0 {
		cfg.MaxReconnects = -1
	}
	log := cfg.Logger

	opts := []nats.Option{
		nats.Name(cfg.Name),
		nats.Timeout(cfg.ConnectTimeout),
		nats.ReconnectWait(cfg.ReconnectWait),
		nats.MaxReconnects(cfg.MaxReconnects),
		nats.ReconnectBufSize(cfg.ReconnectBufSize),
		// Boot without a broker, then keep trying. See the doc comment.
		nats.RetryOnFailedConnect(true),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			detail := ""
			if err != nil {
				detail = err.Error()
			}
			log.WarnContext(ctx, "nats disconnected", slog.String("error", detail))
		}),
		nats.ReconnectHandler(func(nc *nats.Conn) {
			log.InfoContext(ctx, "nats reconnected", slog.String("url", nc.ConnectedUrl()))
		}),
	}

	nc, err := nats.Connect(cfg.URL, opts...)
	if err != nil {
		return nil, fmt.Errorf("%w: connect %s: %w", ErrNotConnected, cfg.URL, err)
	}

	b, err := NewNATSBus(nc, cfg)
	if err != nil {
		nc.Close()
		return nil, err
	}
	if cfg.Streams == nil {
		cfg.Streams = DefaultStreams()
	}
	if serr := b.EnsureStreams(ctx, cfg.Streams); serr != nil {
		// Stream setup failing is not fatal either: a consumer elsewhere may
		// already own the streams, and publishing is what the gateway needs.
		log.WarnContext(ctx, "nats stream setup incomplete", slog.String("error", serr.Error()))
	}
	return b, nil
}

// NewNATSBus wraps an existing connection.
//
// It exists so the integration tests can supply their own connection, and so a
// process that already holds one does not open a second.
func NewNATSBus(nc *nats.Conn, cfg NATSConfig) (*NATSBus, error) {
	if nc == nil {
		return nil, fmt.Errorf("%w: nil connection", ErrNotConnected)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	js, err := jetstream.New(nc)
	if err != nil {
		return nil, fmt.Errorf("bus: jetstream context: %w", err)
	}
	b := &NATSBus{nc: nc, js: js, cfg: cfg, closedCh: make(chan struct{})}
	var once sync.Once
	nc.SetClosedHandler(func(*nats.Conn) { once.Do(func() { close(b.closedCh) }) })
	return b, nil
}

// EnsureStreams creates or updates the streams the platform depends on.
//
// Idempotent, so every process may call it: whichever starts first wins and the
// rest converge. Retention is limits-based with an age bound, because a stream
// that grows without limit becomes an outage of its own.
func (b *NATSBus) EnsureStreams(ctx context.Context, specs []StreamSpec) error {
	maxAge := b.cfg.StreamMaxAge
	if maxAge <= 0 {
		maxAge = defaultStreamMaxAge
	}
	replicas := b.cfg.StreamReplicas
	if replicas <= 0 {
		replicas = 1
	}
	var errs []error
	for _, spec := range specs {
		_, err := b.js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
			Name:      spec.Name,
			Subjects:  spec.Subjects,
			Retention: jetstream.LimitsPolicy,
			Storage:   jetstream.FileStorage,
			Discard:   jetstream.DiscardOld,
			MaxAge:    maxAge,
			MaxBytes:  b.cfg.StreamMaxBytes,
			Replicas:  replicas,
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("stream %s: %w", spec.Name, err))
		}
	}
	return errors.Join(errs...)
}

// isCoreSubject reports whether a subject is delivered over core NATS rather
// than JetStream. Only node-addressed commands are.
func isCoreSubject(subject string) bool {
	return strings.HasPrefix(subject, SubjectRootCommand+"."+segNode+".")
}

// Publish implements [Bus].
//
// For a stream subject it waits for the JetStream acknowledgement, so a
// successful return means the message is persisted. For a command it publishes
// on core NATS and flushes, so a successful return means the server has the
// message — not that any node acted on it, which only an acknowledgement can
// tell you.
// defaultFlushTimeout bounds a core-subject flush when the caller supplied no
// deadline of its own.
const defaultFlushTimeout = 5 * time.Second

func (b *NATSBus) Publish(ctx context.Context, subject string, payload []byte) error {
	b.mu.Lock()
	closed := b.closed
	b.mu.Unlock()
	if closed {
		return ErrBusClosed
	}

	if isCoreSubject(subject) {
		if err := b.nc.Publish(subject, payload); err != nil {
			return fmt.Errorf("bus: publish %s: %w", subject, err)
		}
		// FlushWithContext refuses a context with no deadline outright, so a
		// caller holding a plain background context could never publish a
		// command — which is every core subject there is. Bounding it here also
		// keeps a broker that has stopped answering from parking the caller's
		// goroutine forever, which on the command path is a request that never
		// returns.
		flushCtx := ctx
		if _, ok := ctx.Deadline(); !ok {
			var cancel context.CancelFunc
			flushCtx, cancel = context.WithTimeout(ctx, defaultFlushTimeout)
			defer cancel()
		}
		if err := b.nc.FlushWithContext(flushCtx); err != nil {
			return fmt.Errorf("bus: flush %s: %w", subject, err)
		}
		return nil
	}

	if _, err := b.js.Publish(ctx, subject, payload); err != nil {
		return fmt.Errorf("bus: publish %s: %w", subject, err)
	}
	return nil
}

// natsSub is one subscription over either transport.
type natsSub struct {
	bus     *NATSBus
	subject string

	core   *nats.Subscription
	stream jetstream.ConsumeContext

	once sync.Once
}

// Subject implements [Subscription].
func (s *natsSub) Subject() string { return s.subject }

// Unsubscribe implements [Subscription].
func (s *natsSub) Unsubscribe() error {
	var err error
	s.once.Do(func() {
		if s.stream != nil {
			s.stream.Stop()
		}
		if s.core != nil {
			if uerr := s.core.Unsubscribe(); uerr != nil && !errors.Is(uerr, nats.ErrConnectionClosed) {
				err = fmt.Errorf("bus: unsubscribe %s: %w", s.subject, uerr)
			}
		}
		s.bus.forget(s)
	})
	return err
}

// drain stops the subscription after processing what it already holds.
func (s *natsSub) drain() error {
	var err error
	s.once.Do(func() {
		if s.stream != nil {
			s.stream.Drain()
			<-s.stream.Closed()
		}
		if s.core != nil {
			if derr := s.core.Drain(); derr != nil && !errors.Is(derr, nats.ErrConnectionClosed) {
				err = fmt.Errorf("bus: drain %s: %w", s.subject, derr)
			}
		}
		s.bus.forget(s)
	})
	return err
}

// Subscribe implements [Bus].
func (b *NATSBus) Subscribe(ctx context.Context, subject string, opts SubscribeOptions, h Handler) (Subscription, error) {
	if h == nil {
		return nil, errors.New("bus: subscribe: nil handler")
	}
	if subject == "" {
		return nil, fmt.Errorf("%w: subject is empty", ErrInvalidSubject)
	}
	b.mu.Lock()
	closed := b.closed
	b.mu.Unlock()
	if closed {
		return nil, ErrBusClosed
	}

	switch opts.Delivery {
	case DeliveryEphemeral:
		return b.subscribeCore(ctx, subject, opts, h)
	case DeliveryDurable:
		return b.subscribeStream(ctx, subject, opts, h)
	default:
		return nil, fmt.Errorf("bus: subscribe %s: unknown delivery %d", subject, opts.Delivery)
	}
}

// subscribeCore attaches an at-most-once core NATS subscription.
func (b *NATSBus) subscribeCore(ctx context.Context, subject string, opts SubscribeOptions, h Handler) (Subscription, error) {
	sub := &natsSub{bus: b, subject: subject}
	cb := func(m *nats.Msg) {
		// There is nothing to negatively acknowledge: core NATS has no
		// acknowledgement and nothing will redeliver. The failure is recorded
		// so it is visible, and delivery moves on.
		if herr := h(ctx, Message{Subject: m.Subject, Payload: m.Data}); herr != nil {
			b.cfg.Logger.WarnContext(ctx, "core subscription handler failed",
				slog.String("subject", m.Subject),
				slog.String("error", herr.Error()))
		}
	}

	var (
		ns  *nats.Subscription
		err error
	)
	if opts.Queue != "" {
		ns, err = b.nc.QueueSubscribe(subject, opts.Queue, cb)
	} else {
		ns, err = b.nc.Subscribe(subject, cb)
	}
	if err != nil {
		return nil, fmt.Errorf("bus: subscribe %s: %w", subject, err)
	}

	msgLimit := defaultPendingMsgLimit
	if opts.MaxInFlight > 0 {
		msgLimit = opts.MaxInFlight
	}
	if lerr := ns.SetPendingLimits(msgLimit, defaultPendingByteLimit); lerr != nil {
		return nil, fmt.Errorf("bus: subscribe %s: pending limits: %w", subject, lerr)
	}

	sub.core = ns
	b.remember(sub)
	return sub, nil
}

// subscribeStream attaches a durable JetStream consumer.
func (b *NATSBus) subscribeStream(ctx context.Context, subject string, opts SubscribeOptions, h Handler) (Subscription, error) {
	if opts.Durable == "" {
		return nil, errors.New("bus: subscribe: durable delivery requires a durable name")
	}

	stream := opts.Stream
	if stream == "" {
		name, err := b.js.StreamNameBySubject(ctx, subject)
		if err != nil {
			return nil, fmt.Errorf("bus: resolve stream for %s: %w", subject, err)
		}
		stream = name
	}

	maxAck := defaultMaxAckPending
	if opts.MaxInFlight > 0 {
		maxAck = opts.MaxInFlight
	}

	cons, err := b.js.CreateOrUpdateConsumer(ctx, stream, jetstream.ConsumerConfig{
		Durable:       opts.Durable,
		FilterSubject: subject,
		AckPolicy:     jetstream.AckExplicitPolicy,
		DeliverPolicy: jetstream.DeliverAllPolicy,
		MaxAckPending: maxAck,
	})
	if err != nil {
		return nil, fmt.Errorf("bus: consumer %s on %s: %w", opts.Durable, stream, err)
	}

	sub := &natsSub{bus: b, subject: subject}
	cc, err := cons.Consume(func(m jetstream.Msg) {
		msg := Message{Subject: m.Subject(), Payload: m.Data()}
		if md, merr := m.Metadata(); merr == nil {
			msg.Redelivered = md.NumDelivered > 1
		}
		if herr := h(ctx, msg); herr != nil {
			// Negative acknowledgement: the message returns to the stream and
			// is redelivered. Only a failure that retrying could fix should
			// reach here; see [Handler].
			if nerr := m.Nak(); nerr != nil {
				b.cfg.Logger.WarnContext(ctx, "nak failed",
					slog.String("subject", msg.Subject),
					slog.String("error", nerr.Error()))
			}
			return
		}
		if aerr := m.Ack(); aerr != nil {
			b.cfg.Logger.WarnContext(ctx, "ack failed",
				slog.String("subject", msg.Subject),
				slog.String("error", aerr.Error()))
		}
	})
	if err != nil {
		return nil, fmt.Errorf("bus: consume %s: %w", subject, err)
	}

	sub.stream = cc
	b.remember(sub)
	return sub, nil
}

// remember tracks a subscription so Drain can reach it.
func (b *NATSBus) remember(s *natsSub) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.subs = append(b.subs, s)
}

// forget stops tracking a subscription.
func (b *NATSBus) forget(s *natsSub) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i, cur := range b.subs {
		if cur == s {
			b.subs = append(b.subs[:i], b.subs[i+1:]...)
			return
		}
	}
}

// Drain implements [Bus].
//
// Subscriptions are drained before the connection so that messages already
// pulled are processed rather than abandoned, and the connection's own drain
// then flushes anything still pending on the publish side.
func (b *NATSBus) Drain(ctx context.Context) error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	subs := make([]*natsSub, len(b.subs))
	copy(subs, b.subs)
	b.mu.Unlock()

	var errs []error
	for _, s := range subs {
		if derr := s.drain(); derr != nil {
			errs = append(errs, derr)
		}
	}
	if len(errs) > 0 {
		b.cfg.Logger.WarnContext(ctx, "subscription drain incomplete",
			slog.String("error", errors.Join(errs...).Error()))
	}

	if err := b.nc.Drain(); err != nil {
		b.nc.Close()
		return fmt.Errorf("bus: drain: %w", err)
	}
	select {
	case <-b.closedCh:
		return nil
	case <-ctx.Done():
		b.nc.Close()
		return fmt.Errorf("%w: %w", ErrDrainTimeout, ctx.Err())
	}
}

// Close implements [Bus].
func (b *NATSBus) Close() error {
	b.mu.Lock()
	b.closed = true
	b.mu.Unlock()
	b.nc.Close()
	return nil
}

// Conn exposes the underlying connection for health reporting. Callers must not
// publish or subscribe through it; that is what the [Bus] methods are for.
func (b *NATSBus) Conn() *nats.Conn { return b.nc }

// Compile-time proof NATSBus is a Bus.
var _ Bus = (*NATSBus)(nil)
