package dump

import (
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// JSONSchema names the shape of the JSON rendering.
//
// It is emitted with every document and bumped whenever a field's meaning
// changes, because the conformance harness consumes this output and a silent
// shape change there would be discovered as a wrong pass rather than as an
// error.
const JSONSchema = "jtdump/v1"

// JSONReport is the machine-readable form of a [Report].
//
// The view types in this file exist rather than JSON tags on the decode types
// so that the wire shape is decided in one place and cannot drift when an
// internal field is renamed. Every collection is a slice, never a map, so two
// runs over the same bytes produce byte-identical documents.
type JSONReport struct {
	Schema  string      `json:"schema"`
	Source  string      `json:"source"`
	Bytes   int         `json:"bytes"`
	Frames  int         `json:"frameCount"`
	Clean   bool        `json:"clean"`
	Failed  bool        `json:"failed"`
	Summary JSONSummary `json:"summary"`
	// Problems is stream-level findings.
	Problems []Problem   `json:"problems"`
	Detail   []JSONFrame `json:"frames"`
}

// JSONFrame is the machine-readable form of a [Frame].
type JSONFrame struct {
	Index        int          `json:"index"`
	Offset       int64        `json:"offset"`
	WireLen      int          `json:"wireLen"`
	EscapedLen   int          `json:"escapedLen"`
	UnescapedLen int          `json:"unescapedLen"`
	Stuffed      bool         `json:"stuffed"`
	WireHex      string       `json:"wireHex"`
	Checksum     JSONChecksum `json:"checksum"`
	Header       *JSONHeader  `json:"header"`
	Body         *JSONBody    `json:"body"`
	Extras       []Extra      `json:"extras,omitempty"`
	Regions      []Region     `json:"regions"`
	Problems     []Problem    `json:"problems"`
}

// JSONChecksum is the frame check byte as declared and as computed.
type JSONChecksum struct {
	Checked  bool   `json:"checked"`
	Declared string `json:"declared"`
	Computed string `json:"computed"`
	OK       bool   `json:"ok"`
}

// JSONHeader is the machine-readable form of a decoded header.
type JSONHeader struct {
	MsgID           string `json:"msgID"`
	MsgIDValue      uint16 `json:"msgIDValue"`
	Name            string `json:"name"`
	Known           bool   `json:"known"`
	Direction       string `json:"direction"`
	Edition         string `json:"edition"`
	AutoDetected    bool   `json:"autoDetected"`
	VersionFlag     bool   `json:"versionFlag"`
	FlagAgrees      bool   `json:"flagAgrees"`
	Deviation       bool   `json:"deviation"`
	ProtocolVersion uint8  `json:"protocolVersion"`
	TerminalID      string `json:"terminalID"`
	IMEI            string `json:"imei,omitempty"`
	SerialNo        uint16 `json:"serialNo"`
	HeaderLen       int    `json:"headerLen"`
	BodyLen         uint16 `json:"bodyLen"`
	Encryption      string `json:"encryption"`
	Subpackage      bool   `json:"subpackage"`
	PackageTotal    uint16 `json:"packageTotal,omitempty"`
	PackageIndex    uint16 `json:"packageIndex,omitempty"`
	ReservedBit     bool   `json:"reservedBit"`
}

// JSONBody is the machine-readable form of a decoded body.
type JSONBody struct {
	Type        string      `json:"type"`
	DeclaredLen int         `json:"declaredLen"`
	ActualLen   int         `json:"actualLen"`
	Hex         string      `json:"hex"`
	Fields      []JSONField `json:"fields"`
}

// JSONField is one traced body field.
type JSONField struct {
	Name   string `json:"name"`
	Offset int    `json:"offset"`
	Length int    `json:"length"`
	Raw    string `json:"raw"`
	Value  string `json:"value"`
}

// WriteJSON renders a report as an indented JSON document.
func WriteJSON(w io.Writer, rep *Report) error {
	doc := NewJSONReport(rep)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return fmt.Errorf("%w: %w", ErrWrite, err)
	}
	return nil
}

// NewJSONReport projects a report into its stable serialisable form.
func NewJSONReport(rep *Report) JSONReport {
	doc := JSONReport{
		Schema:   JSONSchema,
		Source:   rep.Source,
		Bytes:    rep.Bytes,
		Frames:   len(rep.Frames),
		Clean:    rep.Clean(),
		Failed:   rep.Failed(),
		Summary:  NewJSONSummary(Summarise(rep)),
		Problems: nonNilProblems(rep.Problems),
		Detail:   make([]JSONFrame, 0, len(rep.Frames)),
	}
	for i := range rep.Frames {
		doc.Detail = append(doc.Detail, newJSONFrame(&rep.Frames[i]))
	}
	return doc
}

// newJSONFrame projects one frame.
func newJSONFrame(f *Frame) JSONFrame {
	jf := JSONFrame{
		Index:        f.Index,
		Offset:       f.Offset,
		WireLen:      f.WireLen,
		EscapedLen:   f.EscapedLen,
		UnescapedLen: f.UnescapedLen,
		Stuffed:      f.Stuffed,
		WireHex:      hexString(f.Wire),
		Checksum: JSONChecksum{
			Checked:  f.ChecksumChecked,
			Declared: hexByte(f.Checksum.Declared),
			Computed: hexByte(f.Checksum.Computed),
			OK:       f.Checksum.OK,
		},
		Extras:   f.Extras,
		Regions:  nonNilRegions(f.Regions),
		Problems: nonNilProblems(f.Problems),
	}
	if f.Header == nil {
		return jf
	}
	h := f.Header
	imei, isIMEI := h.IMEI()
	jh := JSONHeader{
		MsgID:           hexID(h.MsgID),
		MsgIDValue:      h.MsgID,
		Name:            f.MsgName,
		Known:           f.Known,
		Direction:       directionName(f.Direction),
		Edition:         dialectName(f.Detection.Resolved),
		AutoDetected:    f.Detection.CrossChecked,
		VersionFlag:     f.Detection.VersionFlag,
		FlagAgrees:      f.Detection.FlagAgrees,
		Deviation:       f.Detection.Deviation(),
		ProtocolVersion: h.ProtocolVersion,
		TerminalID:      h.TerminalID,
		SerialNo:        h.SerialNo,
		HeaderLen:       f.HeaderLen,
		BodyLen:         h.Props.BodyLen,
		Encryption:      h.Props.Encryption.String(),
		Subpackage:      h.Props.Subpackage,
		PackageTotal:    h.PackageTotal,
		PackageIndex:    h.PackageIndex,
		ReservedBit:     h.Props.Reserved,
	}
	if isIMEI {
		jh.IMEI = imei
	}
	jf.Header = &jh

	jb := JSONBody{
		Type:        bodyTypeName(f.Body),
		DeclaredLen: f.BodyDeclaredLen,
		ActualLen:   len(f.BodyBytes),
		Hex:         hexString(f.BodyBytes),
		Fields:      make([]JSONField, 0, len(f.Fields)),
	}
	for _, fl := range f.Fields {
		jb.Fields = append(jb.Fields, JSONField{
			Name: fl.Name, Offset: fl.Offset, Length: fl.Length, Raw: fl.Raw, Value: fl.Value,
		})
	}
	jf.Body = &jb
	return jf
}

// JSONSummary is the machine-readable form of a [Summary].
type JSONSummary struct {
	Frames          int            `json:"frames"`
	Decoded         int            `json:"decoded"`
	ChecksumFailed  int            `json:"checksumFailures"`
	DecodeFailed    int            `json:"decodeFailures"`
	UnknownMessages int            `json:"unknownMessages"`
	UnmappedTLVs    int            `json:"unmappedTLVs"`
	Deviations      int            `json:"dialectDeviations"`
	Messages        []JSONCount    `json:"messages"`
	Findings        []JSONCount    `json:"findings"`
	Terminals       []JSONTerminal `json:"terminals"`
	Editions        []JSONCount    `json:"editions"`
	FirstSeen       string         `json:"firstSeen,omitempty"`
	LastSeen        string         `json:"lastSeen,omitempty"`
	SpanSeconds     float64        `json:"spanSeconds"`
}

// JSONCount is one counted key in a summary.
type JSONCount struct {
	Key   string `json:"key"`
	Name  string `json:"name,omitempty"`
	Count int    `json:"count"`
}

// JSONTerminal is one distinct terminal identifier seen in a capture.
type JSONTerminal struct {
	TerminalID string `json:"terminalID"`
	IMEI       string `json:"imei,omitempty"`
	Frames     int    `json:"frames"`
}

// WriteSummaryJSON renders an aggregate summary as an indented JSON document,
// which is the form the conformance harness and the audit report consume.
func WriteSummaryJSON(w io.Writer, s Summary) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(NewJSONSummary(s)); err != nil {
		return fmt.Errorf("%w: %w", ErrWrite, err)
	}
	return nil
}

// NewJSONSummary projects a summary into its serialisable form.
func NewJSONSummary(s Summary) JSONSummary {
	js := JSONSummary{
		Frames:          s.Frames,
		Decoded:         s.Decoded,
		ChecksumFailed:  s.ChecksumFailures,
		DecodeFailed:    s.DecodeFailures,
		UnknownMessages: s.UnknownMessages,
		UnmappedTLVs:    s.UnmappedTLVs,
		Deviations:      s.DialectDeviations,
		Messages:        make([]JSONCount, 0, len(s.Messages)),
		Findings:        make([]JSONCount, 0, len(s.Findings)),
		Terminals:       make([]JSONTerminal, 0, len(s.Terminals)),
		Editions:        make([]JSONCount, 0, len(s.Editions)),
	}
	for _, m := range s.Messages {
		js.Messages = append(js.Messages, JSONCount{Key: hexID(m.MsgID), Name: m.Name, Count: m.Count})
	}
	for _, fnd := range s.Findings {
		js.Findings = append(js.Findings, JSONCount{Key: fnd.Key, Name: fnd.Detail, Count: fnd.Count})
	}
	for _, t := range s.Terminals {
		js.Terminals = append(js.Terminals, JSONTerminal(t))
	}
	for _, e := range s.Editions {
		js.Editions = append(js.Editions, JSONCount{Key: e.Key, Count: e.Count})
	}
	if !s.FirstSeen.IsZero() {
		js.FirstSeen = s.FirstSeen.Format(time.RFC3339)
		js.LastSeen = s.LastSeen.Format(time.RFC3339)
		js.SpanSeconds = s.LastSeen.Sub(s.FirstSeen).Seconds()
	}
	return js
}

// nonNilProblems guarantees an empty array rather than null, so consumers need
// no null handling.
func nonNilProblems(p []Problem) []Problem {
	if p == nil {
		return []Problem{}
	}
	return p
}

// nonNilRegions guarantees an empty array rather than null.
func nonNilRegions(r []Region) []Region {
	if r == nil {
		return []Region{}
	}
	return r
}
