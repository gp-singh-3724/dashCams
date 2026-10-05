// Package handler implements the JT/T 808 session protocol on top of the
// transport.
//
// It is where the gateway decides what a frame means: registration issues a
// credential, authentication promotes a session to a trusted identity, and
// everything else is decoded into canonical events. Two principles apply
// throughout and are worth stating because they are easy to violate one frame
// at a time:
//
// Every [protocol.Finding] this package records locates itself in the unescaped
// payload, offset zero being the message-id high byte, or reports a negative
// offset when it cannot be tied to a byte at all. That is the same coordinate
// space the captured field list uses, and the two are rendered against one hex
// dump, so they may not disagree about where byte zero is.
//
//   - A frame is never silently dropped. Anything the gateway cannot fully
//     explain — an unknown message, a checksum failure, an ambiguous header —
//     becomes a [protocol.Finding] and is still acknowledged. The program plan
//     is explicit that packet capture teaches more than the specification does,
//     and that only holds if unexplained traffic is recorded rather than
//     discarded.
//   - Identity is untrusted until authentication. The terminal identifier in a
//     header is public and spoofable, so it is treated as a claim until a
//     credential backs it.
package handler

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/dashcams/platform/jt-gateway/internal/archive"
	"github.com/dashcams/platform/jt-gateway/internal/capture"
	"github.com/dashcams/platform/jt-gateway/internal/session"
	"github.com/dashcams/platform/jt-gateway/internal/subpackage"
	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/frame"
	"github.com/dashcams/platform/jt-protocol/jt808/gbk"
	"github.com/dashcams/platform/jt-protocol/jt808/header"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/jt808/message/body"
	"github.com/dashcams/platform/jt-protocol/profile"
	"github.com/dashcams/platform/jt-protocol/protocol"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// Result codes for the general responses, fixed by the standard.
const (
	resultSuccess     uint8 = 0
	resultFailure     uint8 = 1
	resultUnsupported uint8 = 3
)

// Registration result codes, fixed by the standard.
const (
	regResultSuccess uint8 = 0
	// regResultTerminalRegistered refuses a second registration for a terminal
	// that already holds a credential.
	regResultTerminalRegistered uint8 = 3
	regResultNoSuchTerminal     uint8 = 4
)

// Errors returned by the credential store.
var (
	// ErrNoCredential indicates a device authenticated with a code that was
	// never issued, or that the platform has lost.
	ErrNoCredential = errors.New("handler: no credential for device")
)

// CredentialStore holds the authentication codes issued at registration.
//
// This is the single most operationally critical piece of state the platform
// owns. A device registers once in its life, stores the code in flash, and
// replays it on every reconnect for years. Lose this store and every device in
// the field becomes unauthenticatable with no remote way to re-register them.
type CredentialStore interface {
	// Issue records a credential for a claimed terminal identifier.
	Issue(ctx context.Context, terminalID, code string) error
	// Verify reports whether code matches the credential issued to terminalID.
	Verify(ctx context.Context, terminalID, code string) error
	// Registered reports whether terminalID already holds a credential.
	//
	// This is part of the interface rather than an optional extra because it
	// is a security control, and a security control that silently does not
	// apply is worse than none. Registration is unauthenticated by
	// construction — it is how a device gets its first and only credential —
	// so without this check anyone who can reach the port and knows an IMEI
	// (which is public) can have a live device's credential rotated out from
	// under it.
	Registered(ctx context.Context, terminalID string) (bool, error)
}

// MemoryCredentialStore is an in-memory [CredentialStore] for development and
// tests. Production must use a durable one; see the type's doc comment for why.
type MemoryCredentialStore struct {
	mu sync.RWMutex
	m  map[string]string
}

// NewMemoryCredentialStore returns an empty store.
func NewMemoryCredentialStore() *MemoryCredentialStore {
	return &MemoryCredentialStore{m: make(map[string]string)}
}

// Issue implements [CredentialStore].
func (s *MemoryCredentialStore) Issue(_ context.Context, terminalID, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[terminalID] = code
	return nil
}

// Registered implements [CredentialStore].
func (s *MemoryCredentialStore) Registered(_ context.Context, terminalID string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.m[terminalID]
	return ok, nil
}

// Verify implements [CredentialStore].
//
// The comparison is constant-time. The code is a bearer token sent in the
// clear, so it is already weak; leaking its prefix through timing would be
// gratuitous on top of that.
func (s *MemoryCredentialStore) Verify(_ context.Context, terminalID, code string) error {
	s.mu.RLock()
	want, ok := s.m[terminalID]
	s.mu.RUnlock()
	if !ok {
		return fmt.Errorf("%w: %s", ErrNoCredential, terminalID)
	}
	if !hmac.Equal([]byte(want), []byte(code)) {
		return fmt.Errorf("%w: %s", ErrNoCredential, terminalID)
	}
	return nil
}

// EventSink receives decoded canonical events.
//
// It is an interface so the gateway can publish to a bus in production and to a
// slice in tests, and so that nothing above the handler ever sees a JT/T 808
// byte.
type EventSink interface {
	Publish(ctx context.Context, ev canonical.Event) error
}

// FindingSink receives protocol findings — the unexplained traffic that turns
// into device-profile corrections.
type FindingSink interface {
	Record(ctx context.Context, deviceID, sessionID string, f protocol.Finding)
}

// ReplyCorrelator resolves a pending platform command from an inbound message.
//
// It returns whether the message was consumed as a reply. A false result is
// entirely normal — most uplink traffic answers nothing — so the handler
// continues processing either way.
type ReplyCorrelator interface {
	Deliver(deviceID canonical.DeviceID, msgID, replySerial uint16, b message.Body) bool
}

// Stats is cumulative handler activity.
type Stats struct {
	FramesDecoded   atomic.Int64
	ChecksumErrors  atomic.Int64
	HeaderErrors    atomic.Int64
	BodyErrors      atomic.Int64
	UnknownMessage  atomic.Int64
	Registrations   atomic.Int64
	Authentications atomic.Int64
	AuthFailures    atomic.Int64
	Heartbeats      atomic.Int64
	Locations       atomic.Int64
	EventsPublished atomic.Int64

	// Subpackage counters. Fragments held and groups completed are the normal
	// path; dropped and errored are the ones that mean a device sent a message
	// the platform never acted on, which is invisible without a counter.
	SubpackageFragments atomic.Int64
	SubpackageCompleted atomic.Int64
	SubpackageDropped   atomic.Int64
	SubpackageErrors    atomic.Int64
}

// Config configures a [Handler].
type Config struct {
	// Bootstrap is the profile a session uses before it is identified. It must
	// be permissive: a device that cannot be matched still needs to be decoded
	// far enough to learn what it is.
	Bootstrap *profile.Compiled
	// Resolver picks the profile for an identified device. Nil keeps every
	// session on Bootstrap, which is what a bring-up rig wants.
	Resolver *profile.Resolver

	// Profiles recalls the profile a device was bound to on a previous
	// connection, by IMEI. Optional; nil falls back to this process's own
	// memory of the current run.
	//
	// It matters because a device sends its manufacturer and model exactly
	// once, in a registration message it will never send again. Everything
	// after that — every reconnection, and the entire fleet after a platform
	// restart — arrives with nothing to match a profile on.
	Profiles    ProfileRecaller
	Credentials CredentialStore
	Events      EventSink
	Findings    FindingSink
	// Replies, when set, is offered every decoded uplink body so a pending
	// command can be resolved. It is an interface rather than a concrete
	// dispatcher so the handler does not depend on the command path.
	Replies ReplyCorrelator
	// Capture, when set, retains recent frames for the console's packet
	// inspector. It is nil-safe and off by default, so a gateway that does not
	// want frame retention leaves it nil and pays nothing for it.
	Capture *capture.Recorder

	// Archive, when set, copies each raw frame into the object-store archive
	// and returns the reference events carry. Nil-safe and off by default, the
	// same shape as Capture.
	Archive *archive.Archiver
	Clock   clock.Clock
	Logger  *slog.Logger
	// TenantID scopes events. Single-tenant today, but stamped from the start
	// so isolating tenants later is not a migration across every table.
	TenantID canonical.TenantID
}

// Handler implements [transport.Handler].
type Handler struct {
	cfg   Config
	reg   *session.Registry
	stats Stats

	// profileByDevice remembers which profile each device was bound to, so a
	// reconnect inside this run rebinds without reaching for storage. Guarded
	// because connections are handled concurrently.
	profileMu       sync.RWMutex
	profileByDevice map[canonical.DeviceID]*profile.Compiled
}

// New returns a Handler.
func New(cfg Config, reg *session.Registry) *Handler {
	if cfg.Clock == nil {
		cfg.Clock = clock.System{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Credentials == nil {
		cfg.Credentials = NewMemoryCredentialStore()
	}
	if cfg.TenantID == "" {
		cfg.TenantID = "default"
	}
	return &Handler{cfg: cfg, reg: reg}
}

// Stats returns live counters.
func (h *Handler) Stats() *Stats { return &h.stats }

// OnConnect binds the bootstrap profile to a new session.
func (h *Handler) OnConnect(ctx context.Context, s *session.Session) {
	if h.cfg.Bootstrap != nil {
		s.BindProfile(h.cfg.Bootstrap)
	}
	h.publishLifecycle(ctx, s, canonical.LifecycleConnected, "")
}

// OnDisconnect records the session ending.
func (h *Handler) OnDisconnect(ctx context.Context, s *session.Session, reason error) {
	msg := ""
	if reason != nil {
		msg = reason.Error()
	}
	// Detached on purpose. The transport cancels the connection context before
	// running its teardown, so publishing with it would drop this event at
	// every sink that honours cancellation — which is all of them. Disconnect
	// is the one transition guaranteed to happen for every session, and losing
	// it leaves a device showing as permanently connected.
	h.publishLifecycle(context.WithoutCancel(ctx), s, canonical.LifecycleDisconnected, msg)
}

// OnFrame decodes one frame and responds.
//
// It returns an error only when the session itself is unusable. Every device-
// originated problem — bad checksum, unknown message, malformed body — is
// recorded as a finding, acknowledged where the protocol requires it, and the
// session continues.
func (h *Handler) OnFrame(ctx context.Context, s *session.Session, raw []byte) error {
	h.stats.FramesDecoded.Add(1)

	payload, err := frame.Decode(raw)
	if err != nil {
		h.stats.ChecksumErrors.Add(1)
		f := protocol.Finding{
			Kind:   protocol.FindingKindChecksumMismatch,
			Key:    "frame",
			Detail: err.Error(),
			Offset: -1,
		}
		// A frame the link layer rejected is the single most valuable thing a
		// packet inspector can show, so it is captured before it is counted.
		h.captureUndecodable(s, raw, err, f)
		h.finding(ctx, s, f)
		// Returning nil is the point: a frame the gateway cannot explain is
		// recorded and the session continues. Closing the connection would
		// turn one vendor deviation into a device that never reports again.
		return nil
	}

	prof := s.Profile()
	dialect := profile.DialectAuto
	if prof != nil {
		dialect = prof.Transport.HeaderDialect
	}

	hdr, det, n, err := header.ParseDetect(payload, dialect)
	if err != nil {
		h.stats.HeaderErrors.Add(1)
		f := protocol.Finding{
			Kind:   headerFindingKind(det, err),
			Key:    headerFindingKey(det, err),
			Detail: err.Error(),
			Offset: 0,
		}
		h.captureUndecodable(s, raw, err, f)
		h.finding(ctx, s, f)
		// As above: an unparseable header is recorded, not fatal.
		return nil
	}
	s.SetClaimedID(hdr.TerminalID)

	// The archive is what makes canonical.RawRef mean anything, and the
	// reference has to exist before any event derived from this frame is
	// published, so it is taken here and carried on the context — the same seam
	// the in-flight packet capture already uses. Archive never blocks and never
	// fails: a frame it could not take yields the zero reference, so the event
	// says "no archived source" rather than pointing at bytes nobody wrote.
	if ref := h.cfg.Archive.Archive(ctx, archive.Frame{
		DeviceID:  s.DeviceID(),
		Bytes:     raw,
		At:        h.cfg.Clock.Now().UTC(),
		Sequence:  hdr.SerialNo,
		Direction: archive.DirectionIn,
	}); !ref.Zero() {
		ctx = archive.NewContext(ctx, ref)
	}

	// Capture is begun before anything else is recorded about the frame, so
	// that every finding raised while decoding it lands on the frame that
	// caused it rather than beside it.
	if b := h.cfg.Capture.Begin(h.captureKey(s, &hdr), s.ID, capture.DirectionIn); b != nil {
		b.SetWire(raw)
		b.SetHeader(hdr.MsgID, hdr.SerialNo, hdr.TerminalID, versionNumber(hdr.Version), n)
		defer b.Commit()
		ctx = capture.NewContext(ctx, b)
	}

	if det.Deviation() {
		h.finding(ctx, s, protocol.Finding{
			Kind:   protocol.FindingKindQuirkObserved,
			Key:    det.FindingKey(),
			Detail: det.FindingDetail(),
			Offset: 0,
		})
	}

	bodyBytes := payload[n:]

	// A subpackaged message is only a fragment of a body. Decoding it as if it
	// were whole is not a partial result — it is a confident wrong one: a
	// location report split in two decodes as two positions, the second built
	// from whatever bytes happen to follow, marked as a valid fix and
	// indistinguishable downstream from a real one. Reassembly happens here,
	// before anything looks at the body.
	if hdr.Props.Subpackage {
		complete, ok := h.reassemble(ctx, s, hdr, bodyBytes)
		if !ok {
			return nil
		}
		hdr.SerialNo = complete.FirstSerial
		bodyBytes = complete.Body
		// The reassembled body's offsets are relative to the joined body, not
		// to any one frame's payload, so the header width no longer locates
		// anything in the bytes that arrived. Report offsets from the body.
		return h.dispatch(ctx, s, hdr, bodyBytes, 0)
	}

	return h.dispatch(ctx, s, hdr, bodyBytes, n)
}

// reassemble feeds one fragment to the session's reassembler, returning the
// completed message when this fragment finished a group.
//
// A group that is dropped — expired, over a bound, or contradicted by a second
// fragment claiming a different total — becomes a finding rather than silence,
// because from the device's point of view it sent a message that the platform
// simply never acted on.
func (h *Handler) reassemble(
	ctx context.Context,
	s *session.Session,
	hdr header.Header,
	fragment []byte,
) (*subpackage.Complete, bool) {
	ra := h.reassemblerFor(s)
	if ra == nil {
		return nil, false
	}

	complete, drops, err := ra.Push(hdr, fragment, h.cfg.Clock.Now())
	for _, d := range drops {
		h.reportDrop(ctx, s, d)
	}
	if err != nil {
		h.stats.SubpackageErrors.Add(1)
		h.finding(ctx, s, protocol.Finding{
			Kind:   protocol.FindingKindMalformedBody,
			Key:    fmt.Sprintf("subpackage:0x%04X", hdr.MsgID),
			Detail: err.Error(),
			Offset: -1,
		})
		return nil, false
	}
	if complete == nil {
		// Held, awaiting the rest. Nothing is acknowledged yet: the device is
		// mid-transfer and a general response now would be answering a message
		// that has not finished arriving.
		h.stats.SubpackageFragments.Add(1)
		return nil, false
	}
	h.stats.SubpackageCompleted.Add(1)
	return complete, true
}

// reportDrop turns an abandoned reassembly group into a finding.
func (h *Handler) reportDrop(ctx context.Context, s *session.Session, d subpackage.Drop) {
	h.stats.SubpackageDropped.Add(1)
	h.finding(ctx, s, protocol.Finding{
		Kind: protocol.FindingKindMalformedBody,
		Key:  fmt.Sprintf("subpackage:dropped:%s", d.Reason),
		Detail: fmt.Sprintf("0x%04X abandoned after %d bytes; missing parts %v",
			d.MsgID, d.BytesLost, d.Missing),
		Offset: -1,
	})
}

// reassemblerFor returns the session's reassembler, creating it on first use.
//
// It is per-session rather than per-handler because a group is scoped to one
// device's connection: two devices can have a message of the same id and total
// in flight at once, and a reconnect must not inherit the fragments of a
// session that has gone.
func (h *Handler) reassemblerFor(s *session.Session) *subpackage.Reassembler {
	if ra := s.Reassembler(); ra != nil {
		if r, ok := ra.(*subpackage.Reassembler); ok {
			return r
		}
	}
	r := subpackage.New(subpackage.FromProfile(s.Profile()))
	s.SetReassembler(r)
	return r
}

// dispatch decodes a body and runs the message's behaviour.
//
// headerLen is the header's width in the unescaped payload. It is carried so
// that a decode failure inside the body can be reported at a payload-relative
// offset — the coordinate space the packet inspector, the reference decoder and
// codec.DecodeError all use, where zero is the message-id high byte.
func (h *Handler) dispatch(ctx context.Context, s *session.Session, hdr header.Header, bodyBytes []byte, headerLen int) error {
	dir := message.Uplink
	b, known := message.Default.New(hdr.MsgID, dir)
	if !known {
		h.stats.UnknownMessage.Add(1)
		h.finding(ctx, s, protocol.Finding{
			Kind:   protocol.FindingKindUnknownMessage,
			Key:    fmt.Sprintf("msgid:0x%04X", hdr.MsgID),
			Detail: fmt.Sprintf("%d body bytes preserved", len(bodyBytes)),
			Offset: 0,
		})
		// An unrecognised identifier still decodes, into a Raw body that
		// preserves the bytes, so that the inspector shows a field row rather
		// than nothing at all for the frame it was most likely opened for.
		if cb := capture.FromContext(ctx); cb != nil {
			if raw, ok := b.(message.Decodable); ok {
				raw.DecodeBody(codec.NewReader(bodyBytes, h.stringCodec(s)).Trace(cb.Trace()),
					h.messageContext(s, hdr))
			}
		}
		// Acknowledged as unsupported rather than ignored: a device that gets
		// no reply will retransmit forever.
		return h.sendGeneralResponse(ctx, s, hdr, resultUnsupported)
	}

	dec, ok := b.(message.Decodable)
	if !ok {
		return h.sendGeneralResponse(ctx, s, hdr, resultUnsupported)
	}

	mctx := h.messageContext(s, hdr)
	// Trace is the packet inspector's field list. Handing it the in-flight
	// capture costs nothing when capture is off: a nil destination disables
	// tracing inside the reader.
	r := codec.NewReader(bodyBytes, h.stringCodec(s)).Trace(capture.FromContext(ctx).Trace())
	dec.DecodeBody(r, mctx)
	capture.FromContext(ctx).SetDecodeError(r.Err())
	if err := r.Err(); err != nil {
		h.stats.BodyErrors.Add(1)
		// The codec locates the failure within the body; the finding reports it
		// within the payload, so that a finding and a field row rendered against
		// the same hex dump agree about where byte zero is.
		offset := headerLen
		var derr *codec.DecodeError
		if errors.As(err, &derr) {
			offset += derr.Offset
		}
		h.finding(ctx, s, protocol.Finding{
			Kind:   protocol.FindingKindMalformedBody,
			Key:    fmt.Sprintf("msgid:0x%04X", hdr.MsgID),
			Detail: err.Error(),
			Offset: offset,
		})
		return h.sendGeneralResponse(ctx, s, hdr, resultFailure)
	}

	// Offer the decoded body to the command path first. A device's reply to a
	// platform command is an ordinary uplink message — a general response, a
	// parameter dump, a resource list — so correlation has to happen before the
	// handler's own behaviour, not instead of it.
	h.correlate(s, hdr, b)

	switch m := b.(type) {
	case *body.UpRegistration:
		return h.onRegistration(ctx, s, hdr, m)
	case *body.UpAuthentication:
		return h.onAuthentication(ctx, s, hdr, m)
	case *body.UpHeartbeat:
		h.stats.Heartbeats.Add(1)
		return h.sendGeneralResponse(ctx, s, hdr, resultSuccess)
	case *body.UpLocation:
		return h.onLocation(ctx, s, hdr, m)
	case *body.UpLogout:
		// Acknowledge before closing. Firmware that retries unacknowledged
		// messages will otherwise retransmit the logout into a socket that is
		// already gone. The lifecycle event matters for the same reason: with
		// only the disconnect that OnDisconnect publishes, a deliberate logout
		// is indistinguishable downstream from a dropped connection.
		err := h.sendGeneralResponse(ctx, s, hdr, resultSuccess)
		h.publishLifecycle(ctx, s, canonical.LifecycleLoggedOut, "device logged out")
		s.Close()
		return err
	default:
		return h.sendGeneralResponse(ctx, s, hdr, resultSuccess)
	}
}

// headerFindingKey names the cause of a header parse failure.
//
// Detection.FindingKey answers only for the two dialect outcomes it knows
// about, and returns "" for everything else — a truncated header, a terminal
// identifier that is not BCD, a body length outside the ten-bit field. An empty
// key is worse than a wrong one here, because the console groups findings by
// key: every unrelated header failure in the fleet collapsed into a single
// unnamed bucket, which is precisely the signal a packet-capture audit needs
// separated.
func headerFindingKey(det header.Detection, err error) string {
	if k := det.FindingKey(); k != "" {
		return k
	}
	switch {
	case errors.Is(err, header.ErrShortHeader):
		return "header:truncated"
	case errors.Is(err, header.ErrTerminalID):
		return "header:invalid_terminal_id"
	case errors.Is(err, header.ErrBodyLengthMismatch):
		return "header:body_length_mismatch"
	case errors.Is(err, header.ErrBodyLenRange):
		return "header:body_length_out_of_range"
	case errors.Is(err, header.ErrUnknownDialect):
		return "header:unknown_dialect"
	default:
		return "header:unparseable"
	}
}

// headerFindingKind classifies a header failure.
//
// Only a genuine dialect ambiguity is an ambiguous-dialect finding. Reporting a
// truncated frame as one would send an investigation looking for a 2013/2019
// disagreement that is not there.
func headerFindingKind(det header.Detection, err error) protocol.FindingKind {
	if det.Ambiguous || errors.Is(err, header.ErrAmbiguousDialect) || det.Deviation() {
		return protocol.FindingKindAmbiguousDialect
	}
	return protocol.FindingKindMalformedBody
}

// correlate offers a decoded body to the command path.
//
// The reply serial number is carried differently by different messages: a
// general response echoes it in its body, while a typed reply such as a
// parameter dump carries its own. Only the general response is understood
// generically here; anything else correlates on the message id alone, which is
// what the device profile's reply table is for.
func (h *Handler) correlate(s *session.Session, hdr header.Header, b message.Body) {
	if h.cfg.Replies == nil {
		return
	}
	id := s.DeviceID()
	if id == "" {
		return // nothing can be pending for an unauthenticated session
	}

	var replySerial uint16
	switch m := b.(type) {
	case *body.UpGeneralResponse:
		replySerial = m.ReplySerialNo
	case *body.UpQueryParamsResponse:
		replySerial = m.ReplySerialNo
	default:
		replySerial = hdr.SerialNo
	}
	h.cfg.Replies.Deliver(id, hdr.MsgID, replySerial, b)
}

// onRegistration issues a credential and binds a device profile.
func (h *Handler) onRegistration(ctx context.Context, s *session.Session, hdr header.Header, m *body.UpRegistration) error {
	h.stats.Registrations.Add(1)

	// Refuse an identity that can never authenticate.
	//
	// Registration is answered from the header's terminal identifier, and
	// authentication resolves the device to a fifteen-digit IMEI. A 2013
	// header carries six BCD bytes — twelve digits — which cannot be an IMEI,
	// and the 2013 authentication body carries no IMEI either. So a 2013
	// device used to register successfully, write the issued code to flash,
	// and then fail every authentication for the rest of its life. Registration
	// happens once, so that is a permanent strand with no remote recovery: the
	// worst possible outcome, and strictly worse than refusing here.
	if _, ierr := canonical.ParseDeviceID(identityFromHeader(hdr)); ierr != nil {
		h.stats.AuthFailures.Add(1)
		h.finding(ctx, s, protocol.Finding{
			Kind:   protocol.FindingKindMalformedBody,
			Key:    "registration:not-imei",
			Detail: fmt.Sprintf("terminal %q cannot yield a fifteen-digit IMEI (%v); refused rather than issuing a credential it could never use", hdr.TerminalID, ierr),
			Offset: -1,
		})
		h.cfg.Logger.WarnContext(ctx, "refused registration for a non-IMEI identity",
			slog.String("session_id", s.ID),
			slog.String("terminal_id", hdr.TerminalID),
			slog.String("impact", "the device keeps its one-time registration and can register again once it reports an IMEI"))

		resp := codec.NewWriter(nil, h.stringEncoder(s))
		resp.Field("reply_serial_no").U16(hdr.SerialNo)
		resp.Field("result").U8(regResultNoSuchTerminal)
		if resp.Err() != nil {
			return fmt.Errorf("handler: encode registration refusal: %w", resp.Err())
		}
		return h.send(ctx, s, hdr, 0x8100, resp.Bytes(), "registration refusal")
	}

	// A device registers exactly once in its life. A second registration for a
	// terminal that already holds a credential is therefore never a legitimate
	// device doing normal things — and honouring it would issue a new code and
	// overwrite the old one, leaving the real device replaying a credential
	// that no longer verifies. It never registers again, so that is a permanent
	// lockout recoverable only by an operator.
	//
	// Registration is unauthenticated by construction, and the IMEI it claims
	// is public, so this refusal is the only thing standing between a spoofed
	// frame and a bricked vehicle. Re-registering a genuinely replaced unit is
	// an operator action: revoke the credential first, then let it register.
	registered, rerr := h.cfg.Credentials.Registered(ctx, hdr.TerminalID)
	if rerr != nil {
		return fmt.Errorf("handler: check registration: %w", rerr)
	}
	if registered {
		h.stats.AuthFailures.Add(1)
		h.finding(ctx, s, protocol.Finding{
			Kind:   protocol.FindingKindQuirkObserved,
			Key:    "registration:already_registered",
			Detail: "a terminal that already holds a credential attempted to register again; refused without rotating it",
			Offset: -1,
		})
		h.cfg.Logger.WarnContext(ctx, "refused re-registration",
			slog.String("session_id", s.ID),
			slog.String("terminal_id", hdr.TerminalID),
			slog.String("impact", "the stored credential was left intact; revoke it to allow a genuine re-registration"))

		resp := codec.NewWriter(nil, h.stringEncoder(s))
		resp.Field("reply_serial_no").U16(hdr.SerialNo)
		resp.Field("result").U8(regResultTerminalRegistered)
		if resp.Err() != nil {
			return fmt.Errorf("handler: encode registration refusal: %w", resp.Err())
		}
		return h.send(ctx, s, hdr, 0x8100, resp.Bytes(), "registration refusal")
	}

	code, err := newAuthCode(hdr.TerminalID)
	if err != nil {
		return fmt.Errorf("handler: generate auth code: %w", err)
	}
	if serr := h.cfg.Credentials.Issue(ctx, hdr.TerminalID, code); serr != nil {
		return fmt.Errorf("handler: issue credential: %w", serr)
	}
	h.bindProfile(ctx, s, hdr, m)
	s.MarkRegistered()

	h.cfg.Logger.InfoContext(ctx, "device registered",
		slog.String("session_id", s.ID),
		slog.String("terminal_id", hdr.TerminalID),
		slog.String("manufacturer", gbk.TrimPadding(m.ManufacturerID)),
		slog.String("model", gbk.TrimPadding(m.TerminalModel)))

	h.publishLifecycle(ctx, s, canonical.LifecycleRegistered, "")

	resp := codec.NewWriter(nil, h.stringEncoder(s))
	resp.Field("reply_serial_no").U16(hdr.SerialNo)
	resp.Field("result").U8(regResultSuccess)
	resp.Field("auth_code").Text(code, -1)
	if resp.Err() != nil {
		return fmt.Errorf("handler: encode registration response: %w", resp.Err())
	}
	return h.send(ctx, s, hdr, 0x8100, resp.Bytes(), "registration response")
}

// onAuthentication verifies a credential and promotes the session.
func (h *Handler) onAuthentication(ctx context.Context, s *session.Session, hdr header.Header, m *body.UpAuthentication) error {
	if err := h.cfg.Credentials.Verify(ctx, hdr.TerminalID, m.AuthCode); err != nil {
		h.stats.AuthFailures.Add(1)
		h.cfg.Logger.WarnContext(ctx, "authentication rejected",
			slog.String("session_id", s.ID),
			slog.String("terminal_id", hdr.TerminalID))
		h.publishLifecycle(ctx, s, canonical.LifecycleAuthRejected, "unknown credential")
		return h.sendGeneralResponse(ctx, s, hdr, resultFailure)
	}

	// The IMEI is preferred over the raw terminal field: the 2019 body carries
	// it explicitly, and the header field is a zero-padded twenty-digit form.
	//
	// TrimPadding, not strings.TrimSpace: the body's IMEI is a fixed-width
	// field, so a device that leaves it blank sends fifteen NUL bytes rather
	// than nothing. TrimSpace does not strip NUL, which made the fallback below
	// unreachable for every 2019 frame and rejected devices whose header
	// carried a perfectly good IMEI.
	imeiStr := gbk.TrimPadding(m.IMEI)
	if imeiStr == "" {
		imeiStr, _ = hdr.IMEI()
	}
	id, err := canonical.ParseDeviceID(imeiStr)
	if err != nil {
		// A device whose identity is not a valid IMEI is a finding, not a
		// crash: the requirement documents mandate a fifteen-digit IMEI, and a
		// device violating that is exactly what the audit needs to surface.
		h.stats.AuthFailures.Add(1)
		h.finding(ctx, s, protocol.Finding{
			Kind:   protocol.FindingKindMalformedBody,
			Key:    "identity:not-imei",
			Detail: err.Error(),
			Offset: -1,
		})
		return h.sendGeneralResponse(ctx, s, hdr, resultFailure)
	}

	// Recall the profile before the session is treated as identified. A
	// reconnecting device authenticates but does not re-register, so without
	// this it would decode the rest of its life against the bootstrap profile:
	// every vendor TLV reported unknown, every scaled extra left as raw bytes,
	// and a stream of findings that look like device faults but are ours.
	h.recallProfile(ctx, s, id)

	s.MarkAuthenticated(id)
	if evicted, berr := h.reg.Bind(s); berr != nil {
		return fmt.Errorf("handler: bind session: %w", berr)
	} else if evicted != nil {
		// A device reconnecting after carrier NAT churn is the common cause;
		// two devices sharing an identity is the pathological one. Both look
		// the same here, so the event is logged for the latter's sake.
		h.cfg.Logger.InfoContext(ctx, "session takeover",
			slog.String("device_id", string(id)),
			slog.String("evicted_session", evicted.ID),
			slog.String("new_session", s.ID))
		evicted.Close()
	}

	h.stats.Authentications.Add(1)
	h.cfg.Logger.InfoContext(ctx, "device authenticated",
		slog.String("session_id", s.ID),
		slog.String("device_id", string(id)))
	h.publishLifecycle(ctx, s, canonical.LifecycleAuthenticated, "")

	return h.sendGeneralResponse(ctx, s, hdr, resultSuccess)
}

// onLocation converts a location report into a canonical event.
func (h *Handler) onLocation(ctx context.Context, s *session.Session, hdr header.Header, m *body.UpLocation) error {
	h.stats.Locations.Add(1)

	now := h.cfg.Clock.Now().UTC()
	ev := canonical.Event{
		TenantID:   h.cfg.TenantID,
		DeviceID:   s.DeviceID(),
		Kind:       canonical.EventKindPosition,
		OccurredAt: m.Time,
		ReceivedAt: now,
		ClockSkew:  m.Time.Sub(now),
		Sequence:   hdr.SerialNo,
		Position: &canonical.Position{
			Latitude:   m.Latitude(),
			Longitude:  m.Longitude(),
			AltitudeM:  int32(m.AltitudeM),
			SpeedKPH:   m.SpeedKPH(),
			HeadingDeg: m.HeadingDeg,
			Fixed:      m.Fixed(),
		},
	}

	if prof := s.Profile(); prof != nil {
		ev.ProfileID = prof.ID
		ev.Alarms = h.mapAlarms(ctx, s, prof, m.Alarm)
		ev.Position.Extras, ev.Position.Unknown = h.mapExtras(ctx, s, prof, m.Extras)
	}

	h.publish(ctx, ev)
	return h.sendGeneralResponse(ctx, s, hdr, resultSuccess)
}

// mapAlarms turns the raw alarm word into canonical alarms using the profile.
//
// An asserted bit with no mapping is not discarded: it becomes an
// AlarmKindUnknown carrying its raw bit, plus a finding. Silently ignoring it
// is how a vendor's alarm goes unnoticed until someone asks why an incident
// produced no alert.
func (h *Handler) mapAlarms(ctx context.Context, s *session.Session, prof *profile.Compiled, word uint32) []canonical.Alarm {
	if word == 0 {
		return nil
	}
	var out []canonical.Alarm
	for bit := range 32 {
		if word&(1<<uint(bit)) == 0 {
			continue
		}
		binding, ok := prof.AlarmForBit(bit)
		if !ok {
			h.finding(ctx, s, protocol.Finding{
				Kind:   protocol.FindingKindUnmappedAlarm,
				Key:    fmt.Sprintf("alarm_bit:%d", bit),
				Detail: fmt.Sprintf("alarm word 0x%08X", word),
				Offset: -1,
			})
			out = append(out, canonical.Alarm{
				Kind:     canonical.AlarmKindUnknown,
				Severity: canonical.SeverityWarning,
				Source:   canonical.AlarmSourceStatusWord,
				Active:   true,
				Raw:      canonical.RawAlarm{Word: word, Bit: bit},
			})
			continue
		}
		out = append(out, canonical.Alarm{
			Kind:     binding.Code,
			Severity: binding.Severity,
			Source:   canonical.AlarmSourceStatusWord,
			Active:   true,
			Raw:      canonical.RawAlarm{Word: word, Bit: bit},
		})
	}
	return out
}

// mapExtras splits decoded TLVs into profile-named values and unknowns.
//
// A described TLV is decoded under the meaning its profile declares, so a
// scaled u32 odometer surfaces as "25.6" rather than as four hex bytes. That
// matters beyond tidiness: the profile schema advertises a type, a scale and a
// unit, and a consumer reading it will believe them. Rendering everything as
// hex while advertising otherwise is a quieter kind of data loss than dropping
// the item, because nothing looks wrong.
//
// A TLV that contradicts its declaration — a u32 arriving with three bytes —
// becomes a finding and keeps its bytes, hex-encoded, under its profile name.
// It deliberately does not join the unknown list: that list means "this
// profile does not describe the identifier", and a reviewer promoting entries
// from it would be sent to add a mapping that already exists. The finding says
// what is actually wrong.
func (h *Handler) mapExtras(ctx context.Context, s *session.Session, prof *profile.Compiled, tlvs []body.TLV) (map[string]string, []canonical.RawTLV) {
	if len(tlvs) == 0 {
		return nil, nil
	}
	named := make(map[string]string, len(tlvs))
	var unknown []canonical.RawTLV

	for _, t := range tlvs {
		spec, ok := prof.Extra(t.ID)
		if !ok {
			h.finding(ctx, s, protocol.Finding{
				Kind:   protocol.FindingKindUnknownTLV,
				Key:    fmt.Sprintf("tlv:0x%02X", t.ID),
				Detail: fmt.Sprintf("%d bytes", len(t.Value)),
				Offset: -1,
			})
			unknown = append(unknown, canonical.RawTLV{ID: t.ID, Value: t.Value})
			continue
		}
		value, err := spec.Decode(t.Value)
		if err != nil {
			h.finding(ctx, s, protocol.Finding{
				Kind:   extraFindingKind(err),
				Key:    fmt.Sprintf("tlv:0x%02X", t.ID),
				Detail: err.Error() + "; value preserved as hex",
				Offset: -1,
			})
		}
		named[spec.Name] = value
	}
	if len(named) == 0 {
		named = nil
	}
	return named, unknown
}

// extraFindingKind classifies a failure to decode a described TLV.
//
// The two causes need different queues. A length mismatch is the device
// contradicting the profile, which reads like any other malformed body and is
// evidence for a vendor conversation. Anything else — a decoder this build
// does not register, a wire type it does not know — is the deployment failing
// to keep up with the profile, which is our problem and not the device's; it
// is recorded the same way an unresolved profile is.
func extraFindingKind(err error) protocol.FindingKind {
	if errors.Is(err, profile.ErrExtraLength) {
		return protocol.FindingKindMalformedBody
	}
	return protocol.FindingKindQuirkObserved
}

// ProfileRecaller returns the identifier of the profile a device was last
// bound to.
//
// Implemented by the persistence layer. It is an interface here so that the
// handler does not depend on the store, and so a deployment without one still
// compiles and runs.
type ProfileRecaller interface {
	// ProfileFor returns the profile identifier recorded for a device, or an
	// empty string when none is known.
	ProfileFor(ctx context.Context, imei canonical.DeviceID) (string, error)
}

// recallProfile rebinds a returning device to the profile it was bound to
// before, first from this process's memory and then from durable storage.
//
// The in-memory half covers a reconnect inside one run, which is the common
// case on a flaky mobile network. The durable half is the one that matters in
// production: registration happens once in a device's life, so after a platform
// restart no device will ever send the attributes a profile is matched on
// again, and an in-memory cache would be empty for the whole fleet forever.
func (h *Handler) recallProfile(ctx context.Context, s *session.Session, id canonical.DeviceID) {
	if h.cfg.Resolver == nil || id == "" {
		return
	}
	// A session that already carries a non-bootstrap profile registered on this
	// connection; there is nothing to recall.
	if p := s.Profile(); p != nil && p.ID != h.cfg.Bootstrap.ID {
		return
	}

	if p, ok := h.rememberedProfile(id); ok {
		s.BindProfile(p)
		return
	}
	if h.cfg.Profiles == nil {
		return
	}

	profileID, err := h.cfg.Profiles.ProfileFor(ctx, id)
	if err != nil {
		h.cfg.Logger.WarnContext(ctx, "profile recall failed",
			slog.String("device_id", string(id)),
			slog.String("error", err.Error()))
		return
	}
	if profileID == "" {
		return
	}
	p, ok := h.cfg.Resolver.ByID(profileID)
	if !ok {
		// The device was decoded under a profile this build no longer ships.
		// That is a deployment inconsistency worth surfacing, not a device
		// fault: its stored history was interpreted under rules nothing here
		// can reproduce.
		h.finding(ctx, s, protocol.Finding{
			Kind:   protocol.FindingKindQuirkObserved,
			Key:    "profile:recall_missing",
			Detail: fmt.Sprintf("device was bound to %q, which this build does not ship; staying on bootstrap", profileID),
			Offset: -1,
		})
		return
	}
	s.BindProfile(p)
	h.rememberProfile(id, p)
}

// rememberProfile records a binding so a reconnect inside this run does not
// need to reach for storage.
func (h *Handler) rememberProfile(id canonical.DeviceID, p *profile.Compiled) {
	if id == "" || p == nil {
		return
	}
	h.profileMu.Lock()
	defer h.profileMu.Unlock()
	if h.profileByDevice == nil {
		h.profileByDevice = make(map[canonical.DeviceID]*profile.Compiled)
	}
	h.profileByDevice[id] = p
}

// rememberedProfile returns a binding recorded earlier in this run.
func (h *Handler) rememberedProfile(id canonical.DeviceID) (*profile.Compiled, bool) {
	h.profileMu.RLock()
	defer h.profileMu.RUnlock()
	p, ok := h.profileByDevice[id]
	return p, ok
}

// identityFromHeader returns the IMEI a header claims, trimmed of the padding
// the twenty-digit BCD field carries.
func identityFromHeader(hdr header.Header) string {
	imei, _ := hdr.IMEI()
	return imei
}

// SetReplies attaches the reply correlator after construction.
//
// The handler and the dispatcher each need the other: the dispatcher writes to
// sessions the handler owns, and every uplink body the handler decodes must be
// offered back so a pending command can be matched to its answer. One of the
// two has to be wired second, and this is it.
func (h *Handler) SetReplies(r ReplyCorrelator) { h.cfg.Replies = r }

// bindProfile resolves and attaches a device profile from registration data.
//
// A failure here is never silent. Staying on the permissive bootstrap profile
// means every vendor TLV and alarm bit decodes as unknown, which looks like a
// flood of device deviations when the real cause is a profile that did not
// match — or two that matched equally well and the resolver refused to guess
// between. That is exactly the kind of misattribution a packet-capture audit
// must not have to untangle.
func (h *Handler) bindProfile(ctx context.Context, s *session.Session, hdr header.Header, m *body.UpRegistration) {
	if h.cfg.Resolver == nil {
		return
	}
	imei, _ := hdr.IMEI()
	attrs := profile.Attributes{
		IMEI:           imei,
		ManufacturerID: gbk.TrimPadding(m.ManufacturerID),
		TerminalModel:  gbk.TrimPadding(m.TerminalModel),
	}
	p, err := h.cfg.Resolver.Resolve(attrs)
	if err != nil || p == nil {
		detail := "no profile matched"
		if err != nil {
			detail = err.Error()
		}
		h.finding(ctx, s, protocol.Finding{
			Kind: protocol.FindingKindQuirkObserved,
			Key:  "profile:unresolved",
			Detail: fmt.Sprintf("%s (manufacturer %q model %q); staying on bootstrap",
				detail, attrs.ManufacturerID, attrs.TerminalModel),
			Offset: -1,
		})
		h.cfg.Logger.WarnContext(ctx, "profile unresolved",
			slog.String("session_id", s.ID),
			slog.String("manufacturer", attrs.ManufacturerID),
			slog.String("model", attrs.TerminalModel),
			slog.String("reason", detail))
		return
	}
	s.BindProfile(p)
	// Remembered against the IMEI so the next connection — which carries no
	// manufacturer or model, because registration happens once in a device's
	// life — can rebind without re-deriving anything.
	h.rememberProfile(canonical.DeviceID(imei), p)
}

// sendGeneralResponse sends the 0x8001 platform general response.
func (h *Handler) sendGeneralResponse(ctx context.Context, s *session.Session, hdr header.Header, result uint8) error {
	w := codec.NewWriter(nil, nil)
	w.Field("reply_serial_no").U16(hdr.SerialNo)
	w.Field("reply_msg_id").U16(hdr.MsgID)
	w.Field("result").U8(result)
	if w.Err() != nil {
		return fmt.Errorf("handler: encode general response: %w", w.Err())
	}
	return h.send(ctx, s, hdr, 0x8001, w.Bytes(), "general response")
}

// send frames a downlink body and queues it.
func (h *Handler) send(_ context.Context, s *session.Session, in header.Header, msgID uint16, bodyBytes []byte, what string) error {
	dialect := profile.Dialect2019
	if in.Version == message.V2013 {
		dialect = profile.Dialect2013
	}

	// The body-length field is ten bits, so 1023 is the ceiling the wire can
	// express. Converting a longer body would wrap and put a confident wrong
	// length in the header — a frame the device would parse successfully and
	// interpret as something else entirely. Refuse instead; an outbound body
	// this large is a bug on this side, not a device deviation.
	if len(bodyBytes) > header.MaxBodyLen {
		return fmt.Errorf("handler: %s body is %d bytes, over the %d-byte header field",
			what, len(bodyBytes), header.MaxBodyLen)
	}

	out := header.Header{
		MsgID: msgID,
		Props: header.Properties{
			//nolint:gosec // bounded by the MaxBodyLen guard immediately above
			BodyLen:     uint16(len(bodyBytes)),
			VersionFlag: in.Version == message.V2019,
		},
		Version:         in.Version,
		ProtocolVersion: in.ProtocolVersion,
		TerminalID:      in.TerminalID,
		SerialNo:        s.NextSerial(),
	}

	payload, err := out.Write(nil, dialect)
	if err != nil {
		return fmt.Errorf("handler: encode header for 0x%04X: %w", msgID, err)
	}
	payload = append(payload, bodyBytes...)

	wire := frame.Encode(nil, payload)
	h.captureOutbound(s, out, wire, bodyBytes, len(payload)-len(bodyBytes))

	if serr := s.Send(session.Outbound{
		Payload:     wire,
		SerialNo:    out.SerialNo,
		Description: what,
	}); serr != nil {
		// A saturated queue means the device is not draining. Closing beats
		// blocking: one unresponsive device must not stall the gateway.
		if errors.Is(serr, session.ErrOutboundFull) {
			s.Close()
		}
		return nil
	}
	return nil
}

// messageContext builds the per-frame decode context.
func (h *Handler) messageContext(s *session.Session, hdr header.Header) message.Context {
	return message.Context{Profile: s.Profile(), Version: hdr.Version}
}

// stringCodec returns the text decoder the session's profile calls for.
func (h *Handler) stringCodec(s *session.Session) codec.StringDecoder {
	enc := profile.EncodingGBK
	if p := s.Profile(); p != nil && p.Transport.Strings != "" {
		enc = p.Transport.Strings
	}
	c, err := gbk.New(enc)
	if err != nil {
		return gbk.NewGBK()
	}
	return c
}

func (h *Handler) stringEncoder(s *session.Session) codec.StringEncoder {
	enc := profile.EncodingGBK
	if p := s.Profile(); p != nil && p.Transport.Strings != "" {
		enc = p.Transport.Strings
	}
	c, err := gbk.New(enc)
	if err != nil {
		return gbk.NewGBK()
	}
	return c
}

func (h *Handler) publish(ctx context.Context, ev canonical.Event) {
	// One frame can produce several events; each picks the reference up here
	// rather than threading it through every decode signature. An event no
	// frame produced — a connect or disconnect lifecycle transition — finds
	// nothing on the context and correctly keeps the zero reference.
	if ev.Raw.Zero() {
		ev.Raw = archive.RefFromContext(ctx)
	}
	if h.cfg.Events == nil {
		return
	}
	if err := h.cfg.Events.Publish(ctx, ev); err != nil {
		h.cfg.Logger.ErrorContext(ctx, "publish failed",
			slog.String("device_id", string(ev.DeviceID)),
			slog.String("error", err.Error()))
		return
	}
	h.stats.EventsPublished.Add(1)
}

func (h *Handler) publishLifecycle(ctx context.Context, s *session.Session, t canonical.LifecycleTransition, reason string) {
	now := h.cfg.Clock.Now().UTC()
	h.publish(ctx, canonical.Event{
		TenantID:   h.cfg.TenantID,
		DeviceID:   s.DeviceID(),
		Kind:       canonical.EventKindLifecycle,
		OccurredAt: now,
		ReceivedAt: now,
		Lifecycle: &canonical.Lifecycle{
			Transition: t,
			Reason:     reason,
			RemoteAddr: s.Remote.String(),
		},
	})
}

func (h *Handler) finding(ctx context.Context, s *session.Session, f protocol.Finding) {
	// A captured frame carries the findings it produced. Correlating two
	// separate feeds by timestamp is how "what was wrong with this frame" gets
	// subtly wrong under load, so the answer travels with the frame.
	capture.FromContext(ctx).AddFinding(f.Key, f.Detail, f.Offset)

	if h.cfg.Findings == nil {
		return
	}
	h.cfg.Findings.Record(ctx, string(s.DeviceID()), s.ID, f)
}

// authCodeBytes is the entropy in an issued credential.
const authCodeBytes = 8

// newAuthCode returns a credential for a terminal.
//
// It is random rather than derived, so that knowing a device's IMEI — which is
// public — reveals nothing about its credential. The terminal identifier is
// still mixed in so that a collision across devices is impossible rather than
// merely improbable.
func newAuthCode(terminalID string) (string, error) {
	buf := make([]byte, authCodeBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("handler: read entropy: %w", err)
	}
	sum := sha256.Sum256(append([]byte(terminalID), buf...))
	return hex.EncodeToString(sum[:authCodeBytes]), nil
}

// --------------------------------------------------------------------------
// frame capture
// --------------------------------------------------------------------------

// captureKey names the ring a captured frame belongs in.
//
// Identity arrives late. A device asserts a terminal identifier in every header
// but only proves one at authentication, so the key prefers the authenticated
// IMEI, falls back to what the header claims, and only then to a session-scoped
// key. The middle case is the one that matters: without it a device's
// registration and authentication frames — the two an operator most wants to
// inspect — would land somewhere other than the ring holding everything the
// device sent afterwards.
func (h *Handler) captureKey(s *session.Session, hdr *header.Header) string {
	if id := s.DeviceID(); id != "" {
		return string(id)
	}
	if hdr != nil {
		// Trimmed again on the way out: an all-zero terminal identifier reduces
		// to "0", and a device that has not said who it is must not share a ring
		// with every other device that has not said who it is.
		imei, _ := hdr.IMEI()
		if id := trimBCDPadding(imei); id != "" {
			return id
		}
	}
	if claimed := trimBCDPadding(s.ClaimedID()); claimed != "" {
		return claimed
	}
	// Nothing identifies this connection yet. A session-scoped key keeps its
	// frames out of every other device's ring, and global capture is the only
	// way to see them — which is exactly the bring-up case that needs them.
	return "session:" + s.ID
}

// trimBCDPadding strips the zero padding a BCD terminal identifier carries, so
// that the same device keys the same ring whether it is named by a header field
// or by its authenticated IMEI.
func trimBCDPadding(id string) string {
	return strings.TrimLeft(id, "0")
}

// versionNumber renders a protocol edition as the year the console displays.
func versionNumber(v message.Version) int {
	switch v {
	case message.V2013:
		return 2013
	case message.V2019:
		return 2019
	case message.VersionUnspecified:
		return 0
	default:
		return 0
	}
}

// captureUndecodable records a frame that never reached a decoder.
//
// These are the frames worth the most and the easiest to lose: by definition
// nothing downstream knows what they were, so if the raw bytes are not retained
// here they are gone. The finding that explains the rejection is attached to the
// frame rather than left to be correlated by timestamp.
func (h *Handler) captureUndecodable(s *session.Session, raw []byte, cause error, f protocol.Finding) {
	b := h.cfg.Capture.Begin(h.captureKey(s, nil), s.ID, capture.DirectionIn)
	if b == nil {
		return
	}
	b.SetWire(raw)
	b.SetDecodeError(cause)
	b.AddFinding(f.Key, f.Detail, f.Offset)
	b.Commit()
}

// captureOutbound records a frame the gateway queued for a device.
//
// It captures at enqueue rather than at write, because the write belongs to the
// transport and this is the last point at which the message is still
// structured. The consequence is worth stating plainly: a captured outbound
// frame is one the gateway decided to send, so a device whose queue saturates
// can be shown a frame it never received.
func (h *Handler) captureOutbound(s *session.Session, out header.Header, wire, bodyBytes []byte, headerLen int) {
	b := h.cfg.Capture.Begin(h.captureKey(s, &out), s.ID, capture.DirectionOut)
	if b == nil {
		return
	}
	// Stored frames hold the escaped bytes between the delimiters, which is
	// what the transport hands OnFrame; the encoder puts a delimiter at each
	// end, so they come back off here and are put back at render time.
	if len(wire) >= 2 {
		b.SetWire(wire[1 : len(wire)-1])
	}
	b.SetHeader(out.MsgID, out.SerialNo, out.TerminalID, versionNumber(out.Version), headerLen)

	// The writer has no trace facility, so the field list comes from decoding
	// what was just encoded. It costs one decode of a frame the gateway built
	// itself, only while capture is on, and it is what stops the platform's own
	// traffic — including the registration response carrying the device's
	// credential — rendering as an opaque blob of hex.
	if msg, known := message.Default.New(out.MsgID, message.Downlink); known {
		if dec, ok := msg.(message.Decodable); ok {
			r := codec.NewReader(bodyBytes, h.stringCodec(s)).Trace(b.Trace())
			dec.DecodeBody(r, message.Context{Profile: s.Profile(), Version: out.Version})
			b.SetDecodeError(r.Err())
		}
	}
	b.Commit()
}
