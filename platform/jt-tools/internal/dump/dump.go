// Package dump turns captured JT/T 808 bytes into a human-readable and a
// machine-readable account of exactly what a device sent.
//
// # Why this exists
//
// The program plan is explicit that the first week of work on any candidate
// device is a packet-capture audit: "You will learn more about their protocol
// deviations in one week of this than from any specification." This package is
// the engine of that audit. It is what turns a 72-hour capture into the list of
// deviations that becomes negotiating leverage with the hardware vendor, and
// later into the device profile that encodes them.
//
// # The rule that shapes every function here
//
// A capture full of deviations is the normal case, not the failure case.
// Nothing in this package aborts a run because one frame was wrong. A bad
// checksum, a truncated body, an unknown message identifier, a header whose
// version flag lies about its own layout: each of these is decoded as far as it
// can be, recorded as a [Problem] with a stable grouping key, and the run
// continues. The exit status still reflects that something was wrong — see
// [Report.Clean] — so CI can gate on a capture, but the report is always
// produced.
//
// An unknown message identifier decodes into [message.Raw] and its bytes are
// preserved and printed. Dropping a frame because it was not recognised is how
// a vendor extension stays invisible for a quarter.
//
// # Layering
//
// Decoding ([Decoder.Frame], [Decoder.Stream]) is separate from rendering
// ([WriteTree], [WriteJSON], [WriteHex], [WriteSummary]). Decoding never
// writes anything and never touches the process; rendering never decodes. The
// command in cmd/jtdump owns stdout, stderr and the exit code, which is what
// keeps the printing lint rules satisfiable and the decoders testable.
package dump

import (
	"errors"
	"fmt"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/gbk"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// Sentinel errors. Every error this package returns wraps one of them, so
// callers classify with [errors.Is] rather than by string comparison.
var (
	// ErrNoInput indicates no input source was supplied: no hex, no file and
	// no standard input.
	ErrNoInput = errors.New("dump: no input supplied")

	// ErrBadHex indicates the -hex argument was not hexadecimal once
	// whitespace and 0x prefixes were removed.
	ErrBadHex = errors.New("dump: input is not hexadecimal")

	// ErrProfile indicates a device profile that could not be read, parsed or
	// compiled.
	ErrProfile = errors.New("dump: profile could not be loaded")

	// ErrEncoding indicates a profile naming a string encoding no codec
	// implements.
	ErrEncoding = errors.New("dump: unsupported string encoding")

	// ErrUnknownFormat indicates an output format this package does not
	// render.
	ErrUnknownFormat = errors.New("dump: unknown output format")

	// ErrNoFrames indicates a stream that contained no frame delimiters at
	// all, which usually means the capture is not JT/T 808 or was saved in a
	// container format rather than as raw bytes.
	ErrNoFrames = errors.New("dump: no frames found in input")

	// ErrWrite indicates the destination writer failed mid-render.
	ErrWrite = errors.New("dump: write failed")

	// ErrUnknownMessage indicates a message identifier with no registered
	// decoder. It is a finding, never a reason to drop the frame: the body is
	// preserved verbatim as a [message.Raw].
	ErrUnknownMessage = errors.New("dump: unknown message identifier")

	// ErrUnmappedTLV indicates a location-report TLV the bound profile does
	// not describe. This is the usual shape of an undocumented vendor
	// extension.
	ErrUnmappedTLV = errors.New("dump: TLV not described by the profile")
)

// Format selects a rendering.
type Format string

// Output formats.
const (
	// FormatTree is the annotated per-field rendering. It is the point of the
	// whole tool.
	FormatTree Format = "tree"
	// FormatJSON is the stable machine-readable rendering that later feeds the
	// conformance harness.
	FormatJSON Format = "json"
	// FormatHex is the annotated hex dump alone.
	FormatHex Format = "hex"
)

// ParseFormat validates a format name.
func ParseFormat(s string) (Format, error) {
	switch Format(s) {
	case FormatTree:
		return FormatTree, nil
	case FormatJSON:
		return FormatJSON, nil
	case FormatHex:
		return FormatHex, nil
	default:
		return "", fmt.Errorf("%w: %q, want tree, json or hex", ErrUnknownFormat, s)
	}
}

// Options configures a [Decoder].
type Options struct {
	// Profile is the compiled device profile. A nil profile means
	// [PermissiveProfile], which forces nothing and therefore reports every
	// deviation it can see rather than assuming one vendor's behaviour.
	Profile *profile.Compiled

	// Registry supplies message bodies. A nil registry means
	// [message.Default], which is what the body package registers into.
	Registry *message.Registry

	// MaxFrameLen bounds one frame while splitting a stream. A non-positive
	// value means [frame.DefaultMaxFrameLen]. The bound exists because an
	// unbounded scan buffer is a memory-exhaustion vector on a capture file
	// that is not what it claims to be.
	MaxFrameLen int
}

// Decoder decodes frames under one device profile.
//
// It holds no per-frame state, performs no I/O of its own and is safe for
// concurrent use.
type Decoder struct {
	prof     *profile.Compiled
	reg      *message.Registry
	dialect  profile.Dialect
	strings  codec.StringDecoder
	maxFrame int
}

// New returns a Decoder for opts.
//
// It fails only when the profile names a string encoding no codec implements,
// which is a configuration bug that must surface here rather than as a decode
// that quietly guesses.
func New(opts Options) (*Decoder, error) {
	prof := opts.Profile
	if prof == nil {
		p, err := PermissiveProfile()
		if err != nil {
			return nil, err
		}
		prof = p
	}
	reg := opts.Registry
	if reg == nil {
		reg = message.Default
	}
	enc := prof.Transport.Strings
	if enc == "" {
		enc = profile.EncodingGBK
	}
	strDec, err := gbk.New(enc)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEncoding, err)
	}
	dialect := prof.Transport.HeaderDialect
	if dialect == "" {
		dialect = profile.DialectAuto
	}
	return &Decoder{
		prof:     prof,
		reg:      reg,
		dialect:  dialect,
		strings:  strDec,
		maxFrame: opts.MaxFrameLen,
	}, nil
}

// Profile returns the compiled profile the decoder is bound to.
func (d *Decoder) Profile() *profile.Compiled { return d.prof }

// permissiveReason is recorded against every SMS command of the built-in
// profile, since the tool issues no commands at all.
const permissiveReason = "jtdump inspects captures and never issues commands"

// PermissiveProfile returns the profile used when the operator supplies none.
//
// It is deliberately the least opinionated profile that compiles: automatic
// dialect detection, GBK strings as the standard specifies, UTC timestamps and
// no vendor bindings whatsoever. That matters for an audit — with no extras
// declared, every TLV a device sends is reported as unmapped, which is exactly
// the list a first capture is meant to produce.
//
// UTC is not a guess at the device's zone. It is the absence of one: the
// protocol carries no zone, so an unprofiled capture's timestamps are reported
// as the digits the device actually sent.
func PermissiveProfile() (*profile.Compiled, error) {
	cmds := make(map[canonical.CommandKind]profile.SMSCommand, len(profile.SMSCommandSet()))
	for _, k := range profile.SMSCommandSet() {
		cmds[k] = profile.SMSCommand{Unsupported: true, Reason: permissiveReason}
	}
	p := profile.Profile{
		APIVersion: profile.SchemaVersion,
		ID:         "jtdump/permissive",
		Status:     profile.StatusDraft,
		Transport: profile.Transport{
			HeaderDialect: profile.DialectAuto,
			Timezone:      "UTC",
			MaxBodyLen:    1023,
			Strings:       profile.EncodingGBK,
		},
		UnknownPolicy: profile.UnknownPolicyRecord,
		SMS:           profile.SMS{Commands: cmds},
	}
	c, err := profile.Compile(p)
	if err != nil {
		return nil, fmt.Errorf("%w: built-in permissive profile: %w", ErrProfile, err)
	}
	return c, nil
}
