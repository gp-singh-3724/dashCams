package dispatch

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dashcams/platform/jt-gateway/internal/session"
	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt808/frame"
	"github.com/dashcams/platform/jt-protocol/jt808/header"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/jt808/message/body"
	"github.com/dashcams/platform/jt-protocol/profile"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// Sentinel errors returned by [Dispatcher.Send]. Callers distinguish them with
// [errors.Is]; every returned error wraps at least one of them.
var (
	// ErrUnsupported indicates the device's profile does not implement the
	// command at all, or does not implement the part of it the caller asked
	// for — an absent camera channel, an unbound vendor parameter. It is
	// reported before anything is put on the wire so that an operator is told
	// "this variant has no wake command" rather than watching a request time
	// out.
	ErrUnsupported = errors.New("dispatch: command unsupported by device profile")

	// ErrConfirmationRequired indicates a destructive command arrived without
	// a [canonical.Confirmation].
	ErrConfirmationRequired = errors.New("dispatch: destructive command requires confirmation")

	// ErrConfirmationExpired indicates the presented confirmation is outside
	// its validity window.
	ErrConfirmationExpired = errors.New("dispatch: confirmation expired")

	// ErrConfirmationInvalid indicates the presented token was never issued for
	// this device and command kind, or has already been used. Tokens are
	// single-use so that a retry loop upstream cannot replay one.
	ErrConfirmationInvalid = errors.New("dispatch: confirmation invalid")

	// ErrNoSession indicates the device has no live session on this node.
	ErrNoSession = errors.New("dispatch: no live session for device")

	// ErrNoProfile indicates the session has no compiled profile bound, so
	// nothing can be encoded for it.
	ErrNoProfile = errors.New("dispatch: session has no bound profile")

	// ErrTimeout indicates no reply arrived within the dispatch deadline. The
	// accompanying [Result] carries [canonical.CommandResultTimeout].
	ErrTimeout = errors.New("dispatch: timed out awaiting device reply")

	// ErrNotRetryable accompanies [ErrTimeout] for a non-idempotent command.
	// It states that the command was sent exactly once and deliberately not
	// resent, so its outcome is unknown and must be resolved by observing the
	// device.
	ErrNotRetryable = errors.New("dispatch: non-idempotent command not retried")

	// ErrPendingFull indicates the correlation table is at capacity. The table
	// is bounded on purpose: it is reachable by any operator, so an unbounded
	// one would be a memory leak with an external trigger.
	ErrPendingFull = errors.New("dispatch: pending command table full")

	// ErrInvalidCommand indicates the command is malformed — an undefined
	// kind, an empty device identifier, or missing parameters for its kind.
	ErrInvalidCommand = errors.New("dispatch: invalid command")

	// ErrEncode indicates the command could not be turned into a frame.
	ErrEncode = errors.New("dispatch: encode command")

	// ErrNoMediaEndpoint indicates a streaming command was issued with no
	// media endpoint configured. The device dials out to the address the
	// platform names, so there is nothing sensible to put in the message.
	ErrNoMediaEndpoint = errors.New("dispatch: no media endpoint configured")
)

// Defaults applied to a zero [Config].
const (
	// DefaultTimeout bounds one attempt. It is per attempt, not per command:
	// a retried command may take up to MaxAttempts times this.
	DefaultTimeout = 10 * time.Second
	// DefaultMaxAttempts is the attempt ceiling for idempotent commands.
	// Non-idempotent commands are always sent exactly once regardless.
	DefaultMaxAttempts = 3
	// DefaultRetryBackoff is the pause between attempts.
	DefaultRetryBackoff = 2 * time.Second
	// DefaultMaxPending caps the correlation table across all devices.
	DefaultMaxPending = 4096
	// DefaultConfirmationTTL is how long a destructive-command token stays
	// valid. Short by design: it is a human's "yes, I meant it", not a
	// credential.
	DefaultConfirmationTTL = 60 * time.Second
	// DefaultMaxConfirmations caps outstanding confirmation tokens.
	DefaultMaxConfirmations = 1024
)

// ParamIDs binds the vendor terminal-parameter identifiers that carry settings
// with no standard identifier.
//
// JT/T 808 defines identifiers for server address, port and heartbeat, but none
// for resolution, bitrate, codec or snapshot interval — every vendor picks its
// own. They are configuration rather than constants for the same reason the
// rest of the vendor bindings are: when the vendor finally answers, the answer
// is a config edit, not a code change. A zero identifier means unbound, and the
// corresponding command is refused with [ErrUnsupported].
type ParamIDs struct {
	// Resolution carries the frame size for [canonical.CommandKindSetResolution].
	Resolution uint32
	// Bitrate carries kilobits per second.
	Bitrate uint32
	// Codec carries the compression format.
	Codec uint32
	// SnapshotInterval carries the periodic capture interval in seconds.
	SnapshotInterval uint32
	// SnapshotEnabled carries the periodic capture on/off flag.
	SnapshotEnabled uint32
}

// Config configures a [Dispatcher]. The zero value is usable; every field
// falls back to its documented default.
type Config struct {
	// Clock supplies time. Defaults to [clock.System].
	Clock clock.Clock
	// Logger receives dispatch outcomes. Defaults to [slog.Default].
	Logger *slog.Logger

	// Timeout bounds one attempt.
	Timeout time.Duration
	// MaxAttempts caps attempts for idempotent commands only.
	MaxAttempts int
	// RetryBackoff is the pause between attempts. A negative value disables
	// the pause; zero means the default.
	RetryBackoff time.Duration
	// MaxPending caps the correlation table.
	MaxPending int
	// ConfirmationTTL is a destructive-command token's lifetime.
	ConfirmationTTL time.Duration
	// MaxConfirmations caps outstanding tokens.
	MaxConfirmations int

	// MediaHost is the address devices are told to dial for live view and
	// playback. The media plane's port comes from the device profile, because
	// it is a vendor binding; the host is deployment configuration. Much
	// firmware resolves only dotted quads, so this is effectively permanent
	// once devices are in the field.
	MediaHost string

	// Params binds the vendor parameter identifiers. See [ParamIDs].
	Params ParamIDs
}

func (c *Config) applyDefaults() {
	if c.Clock == nil {
		c.Clock = clock.System{}
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = DefaultMaxAttempts
	}
	switch {
	case c.RetryBackoff == 0:
		c.RetryBackoff = DefaultRetryBackoff
	case c.RetryBackoff < 0:
		// A negative value is an explicit "no pause", which the zero value
		// cannot express because it is also "unset".
		c.RetryBackoff = 0
	}
	if c.MaxPending <= 0 {
		c.MaxPending = DefaultMaxPending
	}
	if c.ConfirmationTTL <= 0 {
		c.ConfirmationTTL = DefaultConfirmationTTL
	}
	if c.MaxConfirmations <= 0 {
		c.MaxConfirmations = DefaultMaxConfirmations
	}
}

// Result is the outcome of one dispatched command.
type Result struct {
	// CommandID echoes [canonical.Command.ID].
	CommandID string
	// DeviceID is the device the command was sent to.
	DeviceID canonical.DeviceID
	// Kind is the canonical command kind.
	Kind canonical.CommandKind
	// MsgID is the outbound message identifier the profile selected.
	MsgID uint16
	// SerialNo is the header serial number of the final attempt, which is what
	// the device echoes back and what the audit log correlates on.
	SerialNo uint16
	// Attempts is how many times the command was put on the wire. It is one
	// for every non-idempotent command, always.
	Attempts int
	// Awaited reports whether a reply was expected at all. It is false when
	// the profile declares no reply for the outbound message, meaning the
	// device does not answer it.
	Awaited bool
	// Outcome is the canonical result.
	Outcome canonical.CommandResult
	// ReplyMsgID is the identifier of the message that answered, zero if none.
	ReplyMsgID uint16
	// ReplyBody is the decoded reply, nil if none. It is the caller's route to
	// a purpose-built reply body such as a stored-media list.
	ReplyBody message.Body
	// Elapsed is how long the command took, measured on the injected clock.
	Elapsed time.Duration
}

// Stats are cumulative dispatcher counters.
type Stats struct {
	// Sent counts frames put on the wire, retries included.
	Sent atomic.Int64
	// Delivered counts replies that matched a pending call.
	Delivered atomic.Int64
	// Unmatched counts replies that matched nothing. A persistently non-zero
	// value means the profile's reply table is wrong or a device is answering
	// with a serial it was never sent.
	Unmatched atomic.Int64
	// TimedOut counts attempts that expired.
	TimedOut atomic.Int64
	// Retried counts retry attempts.
	Retried atomic.Int64
	// NotRetried counts non-idempotent commands whose timeout was deliberately
	// not retried. This is the number an operator wants on a dashboard: each
	// one is a device whose state the platform does not know.
	NotRetried atomic.Int64
	// Rejected counts commands refused before any send.
	Rejected atomic.Int64
	// Expired counts pending entries reaped by the sweeper rather than
	// resolved or timed out by their own caller.
	Expired atomic.Int64
}

// pendingKey identifies one outstanding command.
//
// The device is part of the key because a serial number is per-session and two
// devices routinely have the same one outstanding.
type pendingKey struct {
	device canonical.DeviceID
	serial uint16
}

// confirmKey identifies an issued confirmation token.
type confirmKey struct {
	device canonical.DeviceID
	kind   canonical.CommandKind
}

// reply is what [Dispatcher.Deliver] hands to a waiting caller.
type reply struct {
	msgID uint16
	body  message.Body
}

// pendingCall is one outstanding command awaiting its reply.
type pendingCall struct {
	outMsgID uint16
	// accept is the set of inbound identifiers that may answer, taken from the
	// profile. A reply outside it is not this call's.
	accept map[uint16]struct{}
	// ch is buffered so that Deliver never blocks on a caller that has already
	// given up.
	ch chan reply
	// expiresAt bounds the entry's life independently of its caller, so that
	// the table cannot grow without limit even if a caller is wedged.
	expiresAt time.Time
}

// Dispatcher sends commands to devices and correlates their replies.
//
// A Dispatcher is safe for concurrent use by any number of callers, which is
// the normal case: commands arrive from the API, from scheduled maintenance and
// from the event pipeline at the same time.
type Dispatcher struct {
	cfg   Config
	reg   *session.Registry
	stats Stats

	mu       sync.Mutex
	pending  map[pendingKey]*pendingCall
	confirms map[confirmKey]canonical.Confirmation
}

// New returns a Dispatcher bound to a session registry.
func New(cfg Config, reg *session.Registry) *Dispatcher {
	cfg.applyDefaults()
	return &Dispatcher{
		cfg:      cfg,
		reg:      reg,
		pending:  make(map[pendingKey]*pendingCall),
		confirms: make(map[confirmKey]canonical.Confirmation),
	}
}

// Stats returns live counters. The returned pointer is stable for the
// dispatcher's lifetime.
func (d *Dispatcher) Stats() *Stats { return &d.stats }

// Pending returns the number of commands awaiting a reply.
func (d *Dispatcher) Pending() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.pending)
}

// IssueConfirmation returns a short-lived single-use token authorising one
// destructive command against one device.
//
// The token is random rather than derived, so that knowing a device identifier
// — which is public — does not let a caller mint its own authorisation. It
// expires after [Config.ConfirmationTTL], is consumed by the dispatch that uses
// it, and is replaced if a second one is issued for the same device and kind
// before the first is spent.
func (d *Dispatcher) IssueConfirmation(deviceID canonical.DeviceID, k canonical.CommandKind) canonical.Confirmation {
	now := d.cfg.Clock.Now()
	c := canonical.Confirmation{
		Token:     newToken(),
		IssuedAt:  now,
		ExpiresAt: now.Add(d.cfg.ConfirmationTTL),
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	d.sweepConfirmsLocked(now)
	// The cap is a bound, not a queue: dropping the oldest would let a caller
	// spraying requests invalidate a confirmation a human is about to use.
	if len(d.confirms) >= d.cfg.MaxConfirmations {
		if _, replacing := d.confirms[confirmKey{deviceID, k}]; !replacing {
			return canonical.Confirmation{}
		}
	}
	d.confirms[confirmKey{deviceID, k}] = c
	return c
}

// confirmTokenBytes is the entropy in a confirmation token.
const confirmTokenBytes = 16

// newToken returns a random confirmation token.
//
// crypto/rand.Read is documented never to fail on any supported platform since
// Go 1.24, so there is no error to propagate; it is read into a fixed buffer
// here to keep that fact local.
func newToken() string {
	buf := make([]byte, confirmTokenBytes)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

// Send dispatches a command and waits for the device's reply.
//
// It blocks until the device answers, the attempt budget is exhausted, the
// session closes, or ctx is cancelled — whichever comes first. The returned
// [Result] is populated even when the error is non-nil, so that a timeout still
// carries the serial number and attempt count the audit log needs.
//
// Retries happen only for commands reporting [canonical.CommandKind.Idempotent].
// See the package documentation for why that rule is absolute.
func (d *Dispatcher) Send(ctx context.Context, cmd canonical.Command) (Result, error) {
	res := Result{CommandID: cmd.ID, DeviceID: cmd.DeviceID, Kind: cmd.Kind}

	sess, prof, err := d.resolve(cmd)
	if err != nil {
		d.stats.Rejected.Add(1)
		return res, err
	}

	msgID, bodyBytes, err := d.prepare(cmd, prof)
	if err != nil {
		d.stats.Rejected.Add(1)
		return res, err
	}
	res.MsgID = msgID

	if err = d.checkConfirmation(cmd); err != nil {
		d.stats.Rejected.Add(1)
		return res, err
	}

	accept := acceptSet(prof, msgID)
	res.Awaited = len(accept) > 0
	return d.attempt(ctx, sess, prof, cmd, res, bodyBytes, accept)
}

// resolve finds the device's live session and its compiled profile, and
// rejects a command the device does not implement.
func (d *Dispatcher) resolve(cmd canonical.Command) (*session.Session, *profile.Compiled, error) {
	if !cmd.Kind.Valid() {
		return nil, nil, fmt.Errorf("%w: kind %s", ErrInvalidCommand, cmd.Kind)
	}
	if cmd.DeviceID == "" {
		return nil, nil, fmt.Errorf("%w: empty device id", ErrInvalidCommand)
	}

	sess, ok := d.reg.Lookup(cmd.DeviceID)
	if !ok {
		return nil, nil, fmt.Errorf("%w: %s: %w", ErrNoSession, cmd.DeviceID, session.ErrNoSession)
	}
	prof := sess.Profile()
	if prof == nil {
		return nil, nil, fmt.Errorf("%w: %s", ErrNoProfile, cmd.DeviceID)
	}
	// Checked before encoding so the operator hears "this variant has no wake
	// command" instead of watching a request time out.
	if !prof.Supports(cmd.Kind) {
		return nil, nil, fmt.Errorf("%w: %s on profile %s", ErrUnsupported, cmd.Kind, prof.ID)
	}
	return sess, prof, nil
}

// prepare selects the outbound message identifier and encodes the body.
func (d *Dispatcher) prepare(cmd canonical.Command, prof *profile.Compiled) (msgID uint16, bodyBytes []byte, err error) {
	msgID, ok := prof.MessageIDFor(cmd.Kind)
	if !ok {
		// Supported, but only over SMS. That is a different transport with its
		// own rate limits and delivery semantics, and it is not this
		// dispatcher's to speak.
		return 0, nil, fmt.Errorf("%w: %s has no over-IP form on profile %s",
			ErrUnsupported, cmd.Kind, prof.ID)
	}
	if bodyBytes, err = d.encode(cmd, prof, msgID); err != nil {
		return msgID, nil, err
	}
	return msgID, bodyBytes, nil
}

// acceptSet is the set of inbound identifiers the profile says may answer an
// outbound one. An empty set means the device does not answer this message.
func acceptSet(prof *profile.Compiled, msgID uint16) map[uint16]struct{} {
	ids := prof.RepliesFor(msgID)
	if len(ids) == 0 {
		return nil
	}
	set := make(map[uint16]struct{}, len(ids))
	for _, id := range ids {
		set[id] = struct{}{}
	}
	return set
}

// checkConfirmation enforces the two-phase rule for destructive commands.
//
// The token is consumed on success: a confirmation authorises one dispatch, so
// that a retry loop in the layer above cannot replay a single human "yes" into
// a fleet-wide format.
func (d *Dispatcher) checkConfirmation(cmd canonical.Command) error {
	if !cmd.Kind.Destructive() {
		return nil
	}
	if cmd.Confirm == nil || cmd.Confirm.Token == "" {
		return fmt.Errorf("%w: %s on %s", ErrConfirmationRequired, cmd.Kind, cmd.DeviceID)
	}

	now := d.cfg.Clock.Now()
	if cmd.Confirm.Expired(now) {
		return fmt.Errorf("%w: %s on %s expired at %s",
			ErrConfirmationExpired, cmd.Kind, cmd.DeviceID, cmd.Confirm.ExpiresAt.UTC().Format(time.RFC3339))
	}

	key := confirmKey{cmd.DeviceID, cmd.Kind}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sweepConfirmsLocked(now)

	held, ok := d.confirms[key]
	if !ok {
		return fmt.Errorf("%w: no token issued for %s on %s", ErrConfirmationInvalid, cmd.Kind, cmd.DeviceID)
	}
	if held.Token != cmd.Confirm.Token {
		return fmt.Errorf("%w: token mismatch for %s on %s", ErrConfirmationInvalid, cmd.Kind, cmd.DeviceID)
	}
	if held.Expired(now) {
		delete(d.confirms, key)
		return fmt.Errorf("%w: issued token for %s on %s expired", ErrConfirmationExpired, cmd.Kind, cmd.DeviceID)
	}
	delete(d.confirms, key)
	return nil
}

// sweepConfirmsLocked drops expired tokens. The caller holds d.mu.
func (d *Dispatcher) sweepConfirmsLocked(now time.Time) {
	for k, c := range d.confirms {
		if c.Expired(now) {
			delete(d.confirms, k)
		}
	}
}

// attempt runs the send-and-await loop, retrying only idempotent commands.
func (d *Dispatcher) attempt(
	ctx context.Context,
	sess *session.Session,
	prof *profile.Compiled,
	cmd canonical.Command,
	res Result,
	bodyBytes []byte,
	accept map[uint16]struct{},
) (Result, error) {
	start := d.cfg.Clock.Now()
	maxAttempts := 1
	if cmd.Kind.Idempotent() {
		maxAttempts = d.cfg.MaxAttempts
	}

	for i := range maxAttempts {
		if err := ctx.Err(); err != nil {
			res.Elapsed = d.cfg.Clock.Since(start)
			return res, fmt.Errorf("dispatch: %s on %s: %w", cmd.Kind, cmd.DeviceID, err)
		}
		if i > 0 {
			d.stats.Retried.Add(1)
			if err := d.backoff(ctx, sess); err != nil {
				res.Elapsed = d.cfg.Clock.Since(start)
				return res, err
			}
		}

		out, err := d.attemptOnce(ctx, sess, prof, cmd, res.MsgID, bodyBytes, accept)
		res.Attempts = i + 1
		res.SerialNo = out.serial
		res.Elapsed = d.cfg.Clock.Since(start)

		switch {
		case err != nil && !errors.Is(err, ErrTimeout):
			return res, err
		case err == nil && !res.Awaited:
			// The profile says this message is not answered. Reporting success
			// would be a claim the platform cannot support, so the outcome
			// stays unspecified and the caller knows it was only sent.
			res.Outcome = canonical.CommandResultUnspecified
			return res, nil
		case err == nil:
			res.Outcome = outcomeOf(out.reply)
			res.ReplyMsgID = out.reply.msgID
			res.ReplyBody = out.reply.body
			res.Elapsed = d.cfg.Clock.Since(start)
			return res, nil
		}

		d.stats.TimedOut.Add(1)
		res.Outcome = canonical.CommandResultTimeout

		if !cmd.Kind.Idempotent() {
			// The whole point of the package. A lost acknowledgement is not
			// evidence the device did not act, so this command stops here.
			d.stats.NotRetried.Add(1)
			d.cfg.Logger.WarnContext(ctx, "non-idempotent command timed out; not retried",
				slog.String("device_id", string(cmd.DeviceID)),
				slog.String("command_id", cmd.ID),
				slog.String("kind", cmd.Kind.String()),
				slog.Int("serial_no", int(out.serial)))
			return res, fmt.Errorf("dispatch: %s on %s: %w: %w",
				cmd.Kind, cmd.DeviceID, ErrTimeout, ErrNotRetryable)
		}
	}

	return res, fmt.Errorf("dispatch: %s on %s: %w after %d attempts",
		cmd.Kind, cmd.DeviceID, ErrTimeout, res.Attempts)
}

// backoff waits between attempts, honouring cancellation and session death.
func (d *Dispatcher) backoff(ctx context.Context, sess *session.Session) error {
	if d.cfg.RetryBackoff == 0 {
		return nil
	}
	t := d.cfg.Clock.NewTimer(d.cfg.RetryBackoff)
	defer t.Stop()
	select {
	case <-t.C():
		return nil
	case <-ctx.Done():
		return fmt.Errorf("dispatch: backoff: %w", ctx.Err())
	case <-sess.Done():
		return fmt.Errorf("%w: session closed during backoff", ErrNoSession)
	}
}

// attemptOutcome is one attempt's result.
type attemptOutcome struct {
	serial uint16
	reply  reply
}

// attemptOnce puts one frame on the wire and waits for its reply.
//
// The timer is created before the call is registered so that an observer which
// sees a pending entry is guaranteed the deadline is already armed — which is
// what lets a test advance a [clock.Fake] without racing the dispatcher.
func (d *Dispatcher) attemptOnce(
	ctx context.Context,
	sess *session.Session,
	prof *profile.Compiled,
	cmd canonical.Command,
	msgID uint16,
	bodyBytes []byte,
	accept map[uint16]struct{},
) (attemptOutcome, error) {
	serial := sess.NextSerial()
	payload, err := frameFor(sess, prof, msgID, serial, bodyBytes)
	if err != nil {
		return attemptOutcome{serial: serial}, err
	}

	timer := d.cfg.Clock.NewTimer(d.cfg.Timeout)
	defer timer.Stop()

	key := pendingKey{cmd.DeviceID, serial}
	call := &pendingCall{
		outMsgID:  msgID,
		accept:    accept,
		ch:        make(chan reply, 1),
		expiresAt: d.cfg.Clock.Now().Add(d.cfg.Timeout),
	}
	if rerr := d.register(key, call); rerr != nil {
		return attemptOutcome{serial: serial}, rerr
	}
	defer d.unregister(key)

	if serr := sess.Send(session.Outbound{
		Payload:     payload,
		SerialNo:    serial,
		Description: cmd.Kind.String(),
	}); serr != nil {
		// The session is not closed here. Whether an unresponsive device keeps
		// its socket is the connection owner's decision, not a command's.
		return attemptOutcome{serial: serial}, fmt.Errorf("dispatch: %s on %s: %w", cmd.Kind, cmd.DeviceID, serr)
	}
	d.stats.Sent.Add(1)

	if len(accept) == 0 {
		return attemptOutcome{serial: serial}, nil
	}

	select {
	case r := <-call.ch:
		return attemptOutcome{serial: serial, reply: r}, nil
	case <-timer.C():
		return attemptOutcome{serial: serial}, ErrTimeout
	case <-ctx.Done():
		return attemptOutcome{serial: serial}, fmt.Errorf("dispatch: %s on %s: %w", cmd.Kind, cmd.DeviceID, ctx.Err())
	case <-sess.Done():
		return attemptOutcome{serial: serial}, fmt.Errorf("%w: %s closed while awaiting reply", ErrNoSession, cmd.DeviceID)
	}
}

// register adds a pending call, sweeping expired entries first and refusing to
// exceed the table's cap.
func (d *Dispatcher) register(key pendingKey, call *pendingCall) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sweepPendingLocked(d.cfg.Clock.Now())
	if len(d.pending) >= d.cfg.MaxPending {
		return fmt.Errorf("%w: %d outstanding", ErrPendingFull, len(d.pending))
	}
	d.pending[key] = call
	return nil
}

// unregister removes a pending call.
func (d *Dispatcher) unregister(key pendingKey) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.pending, key)
}

// sweepPendingLocked drops entries past their expiry. The caller holds d.mu.
//
// Callers remove their own entries, so this only ever fires for a caller that
// is wedged or gone. It exists because "only ever" is not a bound: the table is
// reachable by any operator, and a table that can only shrink when a goroutine
// behaves is not bounded at all.
func (d *Dispatcher) sweepPendingLocked(now time.Time) {
	for k, c := range d.pending {
		if now.After(c.expiresAt) {
			delete(d.pending, k)
			d.stats.Expired.Add(1)
		}
	}
}

// Deliver hands an inbound message to the dispatcher, resolving the pending
// call it answers if there is one.
//
// It reports whether the message matched an outstanding command. The frame
// handler calls it for every inbound message and treats false as "this was not
// a command reply", never as an error: devices send unsolicited messages
// constantly.
//
// Matching is on the outbound serial number the device echoed plus the reply
// identifier set the profile declares for that outbound message. A general
// response additionally has its echoed message identifier checked, because that
// field is self-describing and a mismatch means the serial collided rather than
// correlated.
func (d *Dispatcher) Deliver(deviceID canonical.DeviceID, msgID, replySerial uint16, b message.Body) bool {
	key := pendingKey{deviceID, replySerial}

	d.mu.Lock()
	call, ok := d.pending[key]
	if ok {
		if _, accepted := call.accept[msgID]; !accepted {
			ok = false
		} else if gr, isGeneral := b.(*body.UpGeneralResponse); isGeneral && gr.ReplyMsgID != call.outMsgID {
			ok = false
		} else {
			delete(d.pending, key)
		}
	}
	d.mu.Unlock()

	if !ok {
		d.stats.Unmatched.Add(1)
		return false
	}

	// Buffered channel: a caller that has already timed out must not block the
	// connection goroutine delivering this.
	select {
	case call.ch <- reply{msgID: msgID, body: b}:
	default:
	}
	d.stats.Delivered.Add(1)
	return true
}

// outcomeOf maps a reply body to a canonical result.
//
// Only the general response carries an explicit outcome. A purpose-built reply
// — a stored-media list, a parameter dump — is itself the answer, so its
// arrival is the success.
func outcomeOf(r reply) canonical.CommandResult {
	gr, ok := r.body.(*body.UpGeneralResponse)
	if !ok {
		return canonical.CommandResultSuccess
	}
	switch gr.Result {
	case body.UpResultSuccess, body.UpResultAlarmConfirmed:
		return canonical.CommandResultSuccess
	case body.UpResultFailure, body.UpResultWrongMessage:
		return canonical.CommandResultFailure
	case body.UpResultUnsupported:
		return canonical.CommandResultUnsupported
	default:
		return canonical.CommandResultUnspecified
	}
}

// frameFor builds the complete on-wire frame for one attempt.
func frameFor(sess *session.Session, prof *profile.Compiled, msgID, serial uint16, bodyBytes []byte) ([]byte, error) {
	ver, dialect := versionFor(prof)

	terminalID := sess.ClaimedID()
	if terminalID == "" {
		// Before a header has ever been seen the authenticated identity is the
		// only identifier there is. It is the IMEI, which the BCD writer
		// left-pads into the field's width.
		terminalID = string(sess.DeviceID())
	}

	protocolVersion := uint8(0)
	if ver == message.V2019 {
		protocolVersion = jt808ProtocolVersion
	}

	h := header.Header{
		MsgID: msgID,
		Props: header.Properties{
			//nolint:gosec // bounded by the MaxBodyLen guard immediately above
			BodyLen:     uint16(len(bodyBytes)),
			VersionFlag: ver == message.V2019,
		},
		Version:         ver,
		ProtocolVersion: protocolVersion,
		TerminalID:      terminalID,
		SerialNo:        serial,
	}

	payload, err := h.Write(nil, dialect)
	if err != nil {
		return nil, fmt.Errorf("%w: header for 0x%04X: %w", ErrEncode, msgID, err)
	}
	payload = append(payload, bodyBytes...)
	return frame.Encode(nil, payload), nil
}

// jt808ProtocolVersion is the version byte the 2019 edition carries.
const jt808ProtocolVersion = 1

// versionFor resolves the header edition from the profile.
//
// [profile.DialectAuto] resolves to 2019 for downlink, because the platform
// originates these frames and the requirement documents mandate the 2019
// edition — the 2013 terminal identifier field is too narrow for an IMEI.
func versionFor(prof *profile.Compiled) (message.Version, profile.Dialect) {
	if prof.Transport.HeaderDialect == profile.Dialect2013 {
		return message.V2013, profile.Dialect2013
	}
	return message.V2019, profile.Dialect2019
}
