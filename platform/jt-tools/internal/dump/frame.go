package dump

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/frame"
	"github.com/dashcams/platform/jt-protocol/jt808/header"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	jtbody "github.com/dashcams/platform/jt-protocol/jt808/message/body"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// Stage names the layer a [Problem] was found at.
type Stage string

// Decoding stages, from the wire inwards.
const (
	// StageFrame is delimiting, byte stuffing and the checksum.
	StageFrame Stage = "frame"
	// StageHeader is the message header and its dialect detection.
	StageHeader Stage = "header"
	// StageBody is the message body decode.
	StageBody Stage = "body"
	// StageProfile is a body that decoded but that the device profile does not
	// describe, such as an unmapped location TLV.
	StageProfile Stage = "profile"
)

// Problem is one thing wrong with, or merely undocumented about, a frame.
//
// A Problem never stops a run. Key is a stable grouping identifier so that a
// 72-hour capture collapses into a countable list of distinct deviations rather
// than a wall of individual complaints; Detail is what a human reads.
type Problem struct {
	// Stage is the layer the problem was found at.
	Stage Stage `json:"stage"`
	// Key groups identical deviations across a whole capture.
	Key string `json:"key"`
	// Detail is the human-readable explanation.
	Detail string `json:"detail"`
	// Fatal reports that decoding of this frame stopped here. A non-fatal
	// problem is a finding on a frame that was still decoded.
	Fatal bool `json:"fatal"`

	// Err is the underlying error, for errors.Is. It is not serialised; Key
	// and Detail are the stable JSON surface.
	Err error `json:"-"`
}

// Unwrap returns the underlying error so a Problem is errors.Is-testable.
func (p Problem) Unwrap() error { return p.Err }

// Error implements error.
func (p Problem) Error() string {
	return string(p.Stage) + ": " + p.Key + ": " + p.Detail
}

// RegionKind classifies a byte range of a frame for annotation.
type RegionKind string

// Region kinds, in wire order.
const (
	// RegionHeader is a header field.
	RegionHeader RegionKind = "header"
	// RegionBody is a decoded body field.
	RegionBody RegionKind = "body"
	// RegionUndecoded is body bytes no field accounted for.
	RegionUndecoded RegionKind = "undecoded"
	// RegionChecksum is the trailing XOR byte.
	RegionChecksum RegionKind = "checksum"
)

// Region is a labelled byte range within the unescaped frame.
//
// Ranges are half-open and measured from the first header byte, so they index
// the same buffer the header and body decoders saw. The hex dump annotates
// every byte from these, which is how "which byte did this device get wrong"
// gets answered by pointing rather than by counting.
type Region struct {
	// Start is the inclusive offset of the first byte.
	Start int `json:"start"`
	// End is the exclusive offset of the last byte plus one.
	End int `json:"end"`
	// Kind classifies the range.
	Kind RegionKind `json:"kind"`
	// Label is the field name.
	Label string `json:"label"`
	// Value is the decoded value, empty for undecoded ranges.
	Value string `json:"value,omitempty"`
}

// Checksum records the frame check byte as declared and as computed.
type Checksum struct {
	// Declared is the byte the device put on the wire.
	Declared byte `json:"declared"`
	// Computed is the XOR of the header and body actually received.
	Computed byte `json:"computed"`
	// OK reports whether they matched.
	OK bool `json:"ok"`
}

// Extra is one location-report TLV and what the profile makes of it.
type Extra struct {
	// ID is the TLV identifier.
	ID uint8 `json:"id"`
	// Length is the value length in bytes.
	Length int `json:"length"`
	// Raw is the value in hexadecimal.
	Raw string `json:"raw"`
	// Name is the profile-declared name, empty when unmapped.
	Name string `json:"name,omitempty"`
	// Mapped reports whether the profile described this TLV.
	Mapped bool `json:"mapped"`
}

// Frame is everything known about one frame after decoding.
//
// Every field is populated as far as decoding got. A frame that failed at the
// escape layer still carries its wire bytes and its problems; a frame that
// failed at the body still carries its header. Nothing is discarded because
// something later went wrong.
type Frame struct {
	// Index is the frame's ordinal in the run, from one.
	Index int `json:"index"`
	// Offset is the byte offset of the opening delimiter in the input.
	Offset int64 `json:"offset"`
	// WireLen is the frame length including both delimiters.
	WireLen int `json:"wireLen"`
	// EscapedLen is the length between the delimiters, still byte stuffed.
	EscapedLen int `json:"escapedLen"`
	// UnescapedLen is the length after unstuffing, header through checksum.
	UnescapedLen int `json:"unescapedLen"`
	// Stuffed reports whether any byte stuffing was present.
	Stuffed bool `json:"stuffed"`

	// Wire is the escaped bytes between the delimiters.
	Wire []byte `json:"-"`
	// Unescaped is the unstuffed frame, header through checksum inclusive.
	Unescaped []byte `json:"-"`
	// Payload is the unstuffed header and body, without the checksum.
	Payload []byte `json:"-"`

	// Checksum is the frame check byte, declared against computed.
	Checksum Checksum `json:"checksum"`
	// ChecksumChecked reports whether there were enough bytes to check it.
	ChecksumChecked bool `json:"checksumChecked"`

	// Header is the parsed header, nil when the header did not parse.
	Header *header.Header `json:"-"`
	// HeaderLen is the width of the parsed header in bytes.
	HeaderLen int `json:"headerLen"`
	// Detection records how the protocol edition was decided.
	Detection header.Detection `json:"-"`

	// MsgID is the message identifier, valid once the header parsed.
	MsgID uint16 `json:"msgID"`
	// MsgName is the human name, or [unnamedMessage].
	MsgName string `json:"msgName"`
	// Known reports whether the registry had a decoder for MsgID.
	Known bool `json:"known"`
	// Direction is the inferred travel direction.
	Direction message.Direction `json:"-"`

	// Body is the decoded body, a [message.Raw] for an unknown identifier.
	Body message.Body `json:"-"`
	// BodyBytes is the raw body as received.
	BodyBytes []byte `json:"-"`
	// BodyDeclaredLen is the length the header claimed.
	BodyDeclaredLen int `json:"bodyDeclaredLen"`
	// BodyActualLen is the length actually available after the header.
	BodyActualLen int `json:"bodyActualLen"`

	// Fields is the per-field decode trace: name, offset, length, raw bytes
	// and decoded value. Offsets are relative to the body.
	Fields []codec.TraceField `json:"-"`
	// Extras is the location-report TLV list, when the body carries one.
	Extras []Extra `json:"extras,omitempty"`
	// Times is every timestamp decoded from the body, for the capture's span.
	Times []time.Time `json:"-"`

	// Regions annotates the unescaped frame byte by byte.
	Regions []Region `json:"regions"`
	// Problems is every finding, in the order discovered.
	Problems []Problem `json:"problems"`
}

// TerminalID returns the header's terminal identifier, or the empty string when
// the header did not parse.
func (f *Frame) TerminalID() string {
	if f.Header == nil {
		return ""
	}
	return f.Header.TerminalID
}

// Clean reports whether the frame decoded with no findings at all.
func (f *Frame) Clean() bool { return len(f.Problems) == 0 }

// Failed reports whether decoding stopped short of a decoded body.
func (f *Frame) Failed() bool {
	for _, p := range f.Problems {
		if p.Fatal {
			return true
		}
	}
	return false
}

// Err returns the first fatal problem as an error, or nil.
func (f *Frame) Err() error {
	for _, p := range f.Problems {
		if p.Fatal {
			return p
		}
	}
	return nil
}

// note records a non-fatal finding.
func (f *Frame) note(stage Stage, key, detail string, err error) {
	f.Problems = append(f.Problems, Problem{Stage: stage, Key: key, Detail: detail, Err: err})
}

// fail records a finding that stopped this frame's decode.
func (f *Frame) fail(stage Stage, key, detail string, err error) {
	f.Problems = append(f.Problems, Problem{Stage: stage, Key: key, Detail: detail, Fatal: true, Err: err})
}

// Frame decodes one frame's escaped wire bytes.
//
// wire is the content between the two 0x7E delimiters, exactly as
// [frame.SplitFrames] yields it. index and offset locate the frame in the run
// and in the input file, and are carried through to the report so a finding can
// be pointed at with a byte offset.
//
// It never returns an error and never panics. Everything that went wrong is in
// the returned frame's Problems.
func (d *Decoder) Frame(wire []byte, index int, offset int64) Frame {
	f := Frame{
		Index:      index,
		Offset:     offset,
		Wire:       clone(wire),
		EscapedLen: len(wire),
		WireLen:    len(wire) + 2,
		MsgName:    unnamedMessage,
	}

	unescaped, err := frame.Unescape(nil, wire)
	if err != nil {
		f.fail(StageFrame, "frame:bad_escape", escapeDetail(err), err)
		return f
	}
	f.Unescaped = unescaped
	f.UnescapedLen = len(unescaped)
	f.Stuffed = len(unescaped) != len(wire)

	if len(unescaped) < 2 {
		f.fail(StageFrame, "frame:short_frame",
			strconv.Itoa(len(unescaped))+" unescaped bytes, need at least a payload byte and a checksum",
			frame.ErrShortFrame)
		return f
	}

	f.Payload = unescaped[:len(unescaped)-1]
	f.Checksum = Checksum{
		Declared: unescaped[len(unescaped)-1],
		Computed: frame.Checksum(f.Payload),
	}
	f.Checksum.OK = f.Checksum.Declared == f.Checksum.Computed
	f.ChecksumChecked = true
	f.Regions = append(f.Regions, Region{
		Start: len(f.Payload), End: len(unescaped),
		Kind: RegionChecksum, Label: "checksum", Value: hexByte(f.Checksum.Declared),
	})
	if !f.Checksum.OK {
		// Not fatal on purpose. A frame whose checksum is wrong is the most
		// interesting frame in a capture, and refusing to decode it hides
		// precisely the bytes the audit is looking for.
		f.note(StageFrame, "frame:bad_checksum",
			"frame carries "+hexByte(f.Checksum.Declared)+", computed "+hexByte(f.Checksum.Computed),
			frame.ErrBadChecksum)
	}

	d.decodeHeader(&f)
	return f
}

// escapeDetail renders a framing error, preferring the located form.
func escapeDetail(err error) string {
	var fe *frame.FrameError
	if errors.As(err, &fe) {
		return "at offset " + strconv.Itoa(fe.Offset) + ": " + fe.Detail
	}
	return err.Error()
}

// decodeHeader parses the header and, when it can, hands off to the body.
func (d *Decoder) decodeHeader(f *Frame) {
	h, det, n, err := header.ParseDetect(f.Payload, d.dialect)
	f.Detection = det

	switch {
	case err == nil:
	case errors.Is(err, header.ErrBodyLengthMismatch):
		// The header parsed; only its arithmetic is wrong. That is a finding
		// about the device, not a reason to lose the body.
		f.note(StageHeader, "header:body_length_mismatch", err.Error(), err)
	default:
		key := det.FindingKey()
		if key == "" {
			key = "header:parse_error"
		}
		f.fail(StageHeader, key, err.Error(), err)
		return
	}

	f.Header = &h
	f.HeaderLen = n
	f.MsgID = h.MsgID
	f.MsgName = messageLabel(h.MsgID)
	f.Direction = directionFor(h.MsgID)
	f.BodyDeclaredLen = int(h.Props.BodyLen)
	f.Regions = append(f.Regions, headerRegions(h, n)...)

	if det.Deviation() {
		f.note(StageHeader, det.FindingKey(), det.FindingDetail(), header.ErrAmbiguousDialect)
	}

	avail := len(f.Payload) - n
	if avail < 0 {
		avail = 0
	}
	take := min(f.BodyDeclaredLen, avail)
	f.BodyActualLen = avail
	f.BodyBytes = f.Payload[n : n+take]

	switch {
	case f.BodyDeclaredLen > avail:
		f.note(StageBody, "body:truncated",
			"header declares "+strconv.Itoa(f.BodyDeclaredLen)+" body bytes, frame supplies "+strconv.Itoa(avail),
			codec.ErrShortBuffer)
	case avail > f.BodyDeclaredLen:
		f.note(StageBody, "body:excess_bytes",
			strconv.Itoa(avail-f.BodyDeclaredLen)+" bytes past the declared body length",
			codec.ErrShortBuffer)
	}

	d.decodeBody(f, n)
}

// decodeBody decodes the message body and records its field trace.
func (d *Decoder) decodeBody(f *Frame, bodyOff int) {
	body, known := d.reg.New(f.MsgID, f.Direction)
	f.Body = body
	f.Known = known
	if !known {
		f.note(StageProfile, "message:unknown_id:"+hexID(f.MsgID),
			"no decoder registered for "+hexID(f.MsgID)+"; "+
				strconv.Itoa(len(f.BodyBytes))+" body bytes preserved verbatim",
			ErrUnknownMessage)
	}

	dec, ok := body.(message.Decodable)
	if !ok {
		f.note(StageBody, "body:not_decodable",
			hexID(f.MsgID)+" is registered but carries no decoder", ErrUnknownMessage)
		return
	}

	fields := make([]codec.TraceField, 0, 16)
	r := codec.NewReader(f.BodyBytes, d.strings).Trace(&fields)
	dec.DecodeBody(r, message.Context{Profile: d.prof, Version: f.Detection.Version})
	f.Fields = dedupeTrace(fields)

	if err := r.Err(); err != nil {
		f.note(StageBody, "body:decode_error:"+hexID(f.MsgID), err.Error(), err)
	} else if rest := r.Remaining(); rest > 0 {
		f.note(StageBody, "body:trailing_bytes:"+hexID(f.MsgID),
			strconv.Itoa(rest)+" bytes left undecoded at the end of the body", codec.ErrShortBuffer)
	}

	f.Regions = append(f.Regions, bodyRegions(f.Fields, bodyOff, len(f.BodyBytes))...)
	sortRegions(f.Regions)
	d.collectExtras(f)
	f.Times = collectTimes(f.Fields)
}

// dedupeTrace collapses a field that was traced twice over the same bytes.
//
// A BCD timestamp is read as a BCD string and then reinterpreted as a time, so
// the codec records the same six bytes twice: once as digits, once as an
// RFC 3339 instant. Keeping both would double-count the field and overwrite its
// marker in the hex dump, so the later, more interpreted entry wins.
func dedupeTrace(fields []codec.TraceField) []codec.TraceField {
	out := fields[:0]
	for i, fl := range fields {
		if i+1 < len(fields) &&
			fields[i+1].Offset == fl.Offset &&
			fields[i+1].Length == fl.Length &&
			fields[i+1].Name == fl.Name {
			continue
		}
		out = append(out, fl)
	}
	return out
}

// sortRegions orders annotations by their position in the frame, so that the
// hex dump's markers run in reading order however the regions were collected.
func sortRegions(regions []Region) {
	sort.SliceStable(regions, func(i, j int) bool { return regions[i].Start < regions[j].Start })
}

// collectExtras records the location-report TLVs and which of them the profile
// does not describe.
//
// An unmapped TLV is the single most common way a vendor extension shows up in
// a capture, so it is reported as a finding rather than merely printed.
func (d *Decoder) collectExtras(f *Frame) {
	var tlvs []jtbody.TLV
	switch b := f.Body.(type) {
	case *jtbody.UpLocation:
		tlvs = b.Extras
	default:
		return
	}
	if len(tlvs) == 0 {
		return
	}
	f.Extras = make([]Extra, 0, len(tlvs))
	for _, t := range tlvs {
		e := Extra{ID: t.ID, Length: len(t.Value), Raw: hexString(t.Value)}
		if ex, ok := d.prof.Extra(t.ID); ok {
			e.Name, e.Mapped = ex.Name, true
		} else {
			f.note(StageProfile, "profile:unmapped_tlv:"+hexByte(t.ID),
				"location TLV "+hexByte(t.ID)+" carries "+strconv.Itoa(len(t.Value))+
					" bytes that profile "+d.prof.ID+" does not describe", ErrUnmappedTLV)
		}
		f.Extras = append(f.Extras, e)
	}
}

// collectTimes extracts every timestamp the trace decoded.
//
// A BCD timestamp traces as six bytes rendered in RFC 3339, so recognising one
// needs no per-message knowledge — which is what keeps the capture's time span
// working across all forty-one message types and any vendor message added
// later.
func collectTimes(fields []codec.TraceField) []time.Time {
	var out []time.Time
	for _, fl := range fields {
		if fl.Length != 6 {
			continue
		}
		t, err := time.Parse(time.RFC3339, fl.Value)
		if err != nil {
			continue
		}
		out = append(out, t)
	}
	return out
}

// headerRegions rebuilds the header's field layout for annotation.
//
// The header parser does not expose its own trace, and the layout is fully
// determined by the resolved edition and the subpackage flag, so it is
// reconstructed here rather than plumbed through the protocol package.
func headerRegions(h header.Header, headerLen int) []Region {
	out := make([]Region, 0, 7)
	at := 0
	add := func(n int, label, value string) {
		if at+n > headerLen {
			return
		}
		out = append(out, Region{Start: at, End: at + n, Kind: RegionHeader, Label: label, Value: value})
		at += n
	}
	add(2, "msg_id", hexID(h.MsgID)+" "+messageLabel(h.MsgID))
	add(2, "body_props", propsSummary(h.Props))
	if h.Version == message.V2019 {
		add(1, "protocol_version", strconv.FormatUint(uint64(h.ProtocolVersion), 10))
	}
	add(len(h.TerminalID)/2, "terminal_id", h.TerminalID)
	add(2, "serial_no", strconv.FormatUint(uint64(h.SerialNo), 10))
	if h.Props.Subpackage {
		add(2, "package_total", strconv.FormatUint(uint64(h.PackageTotal), 10))
		add(2, "package_index", strconv.FormatUint(uint64(h.PackageIndex), 10))
	}
	if at < headerLen {
		out = append(out, Region{Start: at, End: headerLen, Kind: RegionHeader, Label: "header_remainder"})
	}
	return out
}

// propsSummary renders the properties word for annotation.
func propsSummary(p header.Properties) string {
	s := "body " + strconv.FormatUint(uint64(p.BodyLen), 10) + "B, enc " + p.Encryption.String()
	if p.Subpackage {
		s += ", subpackage"
	}
	if p.VersionFlag {
		s += ", version flag set"
	}
	if p.Reserved {
		s += ", reserved bit set"
	}
	return s
}

// bodyRegions turns the decode trace into annotated ranges, filling any gap the
// decoder did not account for so that every body byte is attributed.
func bodyRegions(fields []codec.TraceField, bodyOff, bodyLen int) []Region {
	out := make([]Region, 0, len(fields)+1)
	covered := 0
	for _, fl := range fields {
		if fl.Offset > covered {
			out = append(out, Region{
				Start: bodyOff + covered, End: bodyOff + fl.Offset,
				Kind: RegionUndecoded, Label: "gap",
			})
		}
		out = append(out, Region{
			Start: bodyOff + fl.Offset, End: bodyOff + fl.Offset + fl.Length,
			Kind: RegionBody, Label: fl.Name, Value: fl.Value,
		})
		covered = fl.Offset + fl.Length
	}
	if covered < bodyLen {
		out = append(out, Region{
			Start: bodyOff + covered, End: bodyOff + bodyLen,
			Kind: RegionUndecoded, Label: "undecoded",
		})
	}
	return out
}

// directionFor infers which way a message travels from its identifier.
//
// The 0x8000 convention holds for JT/T 808, and JT/T 1078 breaks it with 0x1003
// and 0x1205, both of which are device to platform despite sitting below the
// boundary along with the rest of the uplink range. The exceptions are named
// rather than pattern-matched so that adding one is a visible edit.
func directionFor(id uint16) message.Direction {
	if id >= 0x8000 {
		return message.Downlink
	}
	return message.Uplink
}

// clone copies b so that a frame outlives the scanner buffer it came from.
func clone(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// dialectName renders the dialect a frame resolved to.
func dialectName(d profile.Dialect) string {
	switch d {
	case profile.Dialect2013:
		return "2013"
	case profile.Dialect2019:
		return "2019"
	case profile.DialectAuto:
		return "undetermined"
	default:
		return string(d)
	}
}

// fmtOffset renders a byte offset in the 0xNNNN form the hex dump uses.
func fmtOffset(off int) string {
	return fmt.Sprintf("%04X", off)
}
