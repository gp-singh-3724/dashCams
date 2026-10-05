package dump

import (
	"io"
	"sort"
	"time"
)

// MessageCount is how often one message identifier appeared.
type MessageCount struct {
	// MsgID is the identifier.
	MsgID uint16
	// Name is its human name, or [unnamedMessage].
	Name string
	// Known reports whether a decoder is registered for it.
	Known bool
	// Count is the number of frames carrying it.
	Count int
}

// FindingCount is how often one distinct deviation appeared.
type FindingCount struct {
	// Key is the stable grouping key.
	Key string
	// Stage is the layer it was found at.
	Stage Stage
	// Detail is the first example's explanation, which is representative
	// because the key already groups by cause.
	Detail string
	// Count is the number of occurrences across the capture.
	Count int
	// Frames is the index of the first few frames exhibiting it, so an
	// operator can go straight to one.
	Frames []int
}

// TerminalCount is one distinct device seen in a capture.
type TerminalCount struct {
	// TerminalID is the padded BCD identifier as it appeared.
	TerminalID string
	// IMEI is the trimmed identifier when it is plausibly an IMEI.
	IMEI string
	// Frames is how many frames it sent.
	Frames int
}

// EditionCount is how many frames resolved to one protocol edition.
type EditionCount struct {
	// Key is the edition name.
	Key string
	// Count is the number of frames.
	Count int
}

// Summary is the aggregate view of a capture.
//
// This is the shape of the 72-hour audit report: what the device sent, how
// often, which of it the platform could not decode, and every distinct
// deviation with a count. The counts are what turn "their firmware is a bit
// odd" into "in 72 hours this device sent 41,208 frames, of which 312 carried a
// TLV it never documented".
type Summary struct {
	// Source and Bytes describe the input.
	Source string
	Bytes  int

	// Frames is the number of frames found, Decoded the number that produced a
	// body.
	Frames  int
	Decoded int

	// ChecksumFailures, DecodeFailures, UnknownMessages, UnmappedTLVs and
	// DialectDeviations are the headline counts.
	ChecksumFailures  int
	DecodeFailures    int
	UnknownMessages   int
	UnmappedTLVs      int
	DialectDeviations int

	// Messages, Findings, Terminals and Editions are sorted deterministically:
	// by count descending then by key, so two runs over the same capture
	// produce the same report.
	Messages  []MessageCount
	Findings  []FindingCount
	Terminals []TerminalCount
	Editions  []EditionCount

	// FirstSeen and LastSeen bound every timestamp decoded from the bodies.
	// They are the device's own clock, not the platform's, which is exactly
	// what makes a clock-skew deviation visible.
	FirstSeen time.Time
	LastSeen  time.Time
}

// Span returns the interval between the first and last device timestamp.
func (s Summary) Span() time.Duration {
	if s.FirstSeen.IsZero() || s.LastSeen.IsZero() {
		return 0
	}
	return s.LastSeen.Sub(s.FirstSeen)
}

// maxFindingExamples bounds how many frame indices a finding cites. Three is
// enough to look at and short enough to print.
const maxFindingExamples = 3

// Summarise aggregates a report.
func Summarise(rep *Report) Summary {
	s := Summary{Source: rep.Source, Bytes: rep.Bytes, Frames: len(rep.Frames)}

	msgs := make(map[uint16]*MessageCount)
	finds := make(map[string]*FindingCount)
	terms := make(map[string]*TerminalCount)
	eds := make(map[string]int)

	record := func(p Problem, frameIndex int) {
		fc, ok := finds[p.Key]
		if !ok {
			fc = &FindingCount{Key: p.Key, Stage: p.Stage, Detail: p.Detail}
			finds[p.Key] = fc
		}
		fc.Count++
		if len(fc.Frames) < maxFindingExamples && frameIndex > 0 {
			fc.Frames = append(fc.Frames, frameIndex)
		}
	}

	for i := range rep.Frames {
		f := &rep.Frames[i]
		if f.ChecksumChecked && !f.Checksum.OK {
			s.ChecksumFailures++
		}
		if f.Failed() {
			s.DecodeFailures++
		}
		for _, p := range f.Problems {
			record(p, f.Index)
			// Dialect deviations are counted once per frame below rather than
			// once per problem, so that a frame cannot be counted twice.
			if p.Stage == StageProfile {
				s.countProfileProblem(p)
			}
		}
		if f.Detection.Deviation() {
			s.DialectDeviations++
		}
		if f.Header == nil {
			continue
		}
		s.Decoded++
		eds[dialectName(f.Detection.Resolved)]++
		countMessage(msgs, f)
		countTerminal(terms, f)
		s.observeTimes(f.Times)
	}
	for _, p := range rep.Problems {
		record(p, 0)
	}

	s.Messages = sortMessages(msgs)
	s.Findings = sortFindings(finds)
	s.Terminals = sortTerminals(terms)
	s.Editions = sortEditions(eds)
	return s
}

// countProfileProblem attributes a profile-stage finding to a headline count.
func (s *Summary) countProfileProblem(p Problem) {
	switch {
	case hasPrefix(p.Key, "message:unknown_id:"):
		s.UnknownMessages++
	case hasPrefix(p.Key, "profile:unmapped_tlv:"):
		s.UnmappedTLVs++
	}
}

// observeTimes widens the capture's time span.
func (s *Summary) observeTimes(times []time.Time) {
	for _, t := range times {
		if t.IsZero() {
			continue
		}
		if s.FirstSeen.IsZero() || t.Before(s.FirstSeen) {
			s.FirstSeen = t
		}
		if s.LastSeen.IsZero() || t.After(s.LastSeen) {
			s.LastSeen = t
		}
	}
}

// countMessage tallies one frame's message identifier.
func countMessage(msgs map[uint16]*MessageCount, f *Frame) {
	mc, ok := msgs[f.MsgID]
	if !ok {
		mc = &MessageCount{MsgID: f.MsgID, Name: f.MsgName, Known: f.Known}
		msgs[f.MsgID] = mc
	}
	mc.Count++
}

// countTerminal tallies one frame's terminal identifier.
func countTerminal(terms map[string]*TerminalCount, f *Frame) {
	id := f.TerminalID()
	if id == "" {
		return
	}
	tc, ok := terms[id]
	if !ok {
		tc = &TerminalCount{TerminalID: id}
		if imei, isIMEI := f.Header.IMEI(); isIMEI {
			tc.IMEI = imei
		}
		terms[id] = tc
	}
	tc.Frames++
}

// hasPrefix is strings.HasPrefix, kept local so this file needs no import for
// one call.
func hasPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}

// sortMessages orders by count descending then identifier ascending.
func sortMessages(m map[uint16]*MessageCount) []MessageCount {
	out := make([]MessageCount, 0, len(m))
	for _, v := range m {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].MsgID < out[j].MsgID
	})
	return out
}

// sortFindings orders by count descending then key ascending.
func sortFindings(m map[string]*FindingCount) []FindingCount {
	out := make([]FindingCount, 0, len(m))
	for _, v := range m {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// sortTerminals orders by frame count descending then identifier ascending.
func sortTerminals(m map[string]*TerminalCount) []TerminalCount {
	out := make([]TerminalCount, 0, len(m))
	for _, v := range m {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Frames != out[j].Frames {
			return out[i].Frames > out[j].Frames
		}
		return out[i].TerminalID < out[j].TerminalID
	})
	return out
}

// sortEditions orders by count descending then name ascending.
func sortEditions(m map[string]int) []EditionCount {
	out := make([]EditionCount, 0, len(m))
	for k, v := range m {
		out = append(out, EditionCount{Key: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// WriteSummary renders the aggregate audit report.
func WriteSummary(w io.Writer, s Summary) error {
	o := &out{w: w}
	o.printf("capture %s: %d bytes, %d frame%s, %d decoded\n",
		s.Source, s.Bytes, s.Frames, plural(s.Frames), s.Decoded)
	o.printf("  checksum failures  %d\n", s.ChecksumFailures)
	o.printf("  decode failures    %d\n", s.DecodeFailures)
	o.printf("  unknown message ids %d\n", s.UnknownMessages)
	o.printf("  unmapped TLVs      %d\n", s.UnmappedTLVs)
	o.printf("  dialect deviations %d\n", s.DialectDeviations)

	if !s.FirstSeen.IsZero() {
		o.printf("  device time span   %s to %s (%s)\n",
			s.FirstSeen.Format(time.RFC3339), s.LastSeen.Format(time.RFC3339), s.Span())
	} else {
		o.printf("  device time span   no timestamps decoded\n")
	}

	if len(s.Editions) > 0 {
		o.printf("\neditions\n")
		for _, e := range s.Editions {
			o.printf("  %-10s %6d\n", e.Key, e.Count)
		}
	}

	o.printf("\nmessages\n")
	for _, m := range s.Messages {
		note := ""
		if !m.Known {
			note = "  (no decoder registered)"
		}
		o.printf("  %s %6d  %s%s\n", hexID(m.MsgID), m.Count, m.Name, note)
	}

	o.printf("\nterminals (%d distinct)\n", len(s.Terminals))
	for _, t := range s.Terminals {
		imei := ""
		if t.IMEI != "" {
			imei = "  imei " + t.IMEI
		}
		o.printf("  %-22s %6d frame%s%s\n", t.TerminalID, t.Frames, plural(t.Frames), imei)
	}

	o.printf("\nfindings (%d distinct)\n", len(s.Findings))
	if len(s.Findings) == 0 {
		o.printf("  none: every frame decoded cleanly\n")
	}
	for _, f := range s.Findings {
		o.printf("  %6d  %-44s %s\n", f.Count, f.Key, truncate(f.Detail, 72))
		if len(f.Frames) > 0 {
			o.printf("          first seen in frame%s %s\n", plural(len(f.Frames)), joinInts(f.Frames))
		}
	}
	return o.Err()
}

// joinInts renders frame indices for the findings list.
func joinInts(xs []int) string {
	var b []byte
	for i, x := range xs {
		if i > 0 {
			b = append(b, ',', ' ')
		}
		b = appendInt(b, x)
	}
	return string(b)
}

// appendInt appends a decimal integer without allocating a string.
func appendInt(b []byte, x int) []byte {
	if x == 0 {
		return append(b, '0')
	}
	var tmp [20]byte
	i := len(tmp)
	for x > 0 {
		i--
		tmp[i] = byte('0' + x%10)
		x /= 10
	}
	return append(b, tmp[i:]...)
}
