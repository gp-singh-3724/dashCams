package dump

import (
	"bytes"
	"errors"
	"strconv"

	"github.com/dashcams/platform/jt-protocol/jt808/frame"
)

// StageStream is the layer that finds frames in a byte stream at all, before
// any one frame is decoded.
const StageStream Stage = "stream"

// Report is the result of decoding one input.
//
// A Report is always produced. Even an input with no frames in it returns a
// Report carrying the reason, because "this capture is not what you think it
// is" is a finding the audit needs as much as any protocol deviation.
type Report struct {
	// Source names where the bytes came from, for the rendered header.
	Source string `json:"source"`
	// Bytes is the total input length.
	Bytes int `json:"bytes"`
	// Frames is every frame found, in stream order.
	Frames []Frame `json:"frames"`
	// Problems is stream-level findings: skipped garbage, a truncated tail, an
	// oversized frame. Per-frame findings live on the frame.
	Problems []Problem `json:"problems"`
}

// Clean reports whether every frame decoded with no findings and the stream
// itself had none. It is what the command turns into an exit status.
func (r *Report) Clean() bool {
	if len(r.Problems) > 0 {
		return false
	}
	for i := range r.Frames {
		if !r.Frames[i].Clean() {
			return false
		}
	}
	return true
}

// Failed reports whether any frame failed to decode or failed its checksum.
//
// This is the CI gate: a capture with unmapped TLVs is informative, a capture
// with checksum failures or undecodable frames is a problem.
func (r *Report) Failed() bool {
	for i := range r.Frames {
		f := &r.Frames[i]
		if f.Failed() || (f.ChecksumChecked && !f.Checksum.OK) {
			return true
		}
	}
	for _, p := range r.Problems {
		if p.Fatal {
			return true
		}
	}
	return false
}

// Stream splits data into frames and decodes each one.
//
// It tolerates everything a real TCP capture contains: bytes before the first
// delimiter from a reconnect that resumed mid-frame, doubled or shared 0x7E
// delimiters between back-to-back frames, and a tail cut off when the
// connection dropped. Each of those is recorded as a stream-level finding and
// then stepped over.
//
// The whole input is held in memory deliberately. A [bufio.Scanner] cannot
// report where in the file a token began, and a finding that cannot be pointed
// at with a byte offset is much less useful to a vendor argument. Frame growth
// is still bounded by the split function's maximum frame length.
func (d *Decoder) Stream(source string, data []byte) *Report {
	rep := &Report{Source: source, Bytes: len(data)}
	split := frame.SplitFrames(d.maxFrame)

	pos, index, prevEnd := 0, 0, 0
	for pos < len(data) {
		advance, token, err := split(data[pos:], true)
		if err != nil {
			rep.Problems = append(rep.Problems, Problem{
				Stage: StageStream, Key: "stream:oversized_frame",
				Detail: "at offset " + strconv.Itoa(pos) + ": " + err.Error(),
				Fatal:  true, Err: err,
			})
			break
		}
		if advance <= 0 {
			break
		}
		if token != nil {
			start := pos + advance - len(token)
			if gap := start - 1 - prevEnd; gap > 0 && !onlyDelimiters(data[prevEnd:start-1]) {
				// A run of nothing but delimiters is a doubled or shared 0x7E
				// between back-to-back frames, which firmware does routinely
				// and which is not worth reporting. Anything else genuinely
				// was not part of a frame.
				rep.Problems = append(rep.Problems, Problem{
					Stage: StageStream, Key: "stream:skipped_bytes",
					Detail: strconv.Itoa(gap) + " bytes at offset " + strconv.Itoa(prevEnd) +
						" were not part of any frame",
					Err: frame.ErrShortFrame,
				})
			}
			index++
			rep.Frames = append(rep.Frames, d.Frame(token, index, int64(start-1)))
			prevEnd = start + len(token) + 1
		}
		pos += advance
	}

	d.noteTail(rep, data, prevEnd)
	if len(rep.Frames) == 0 {
		rep.Problems = append(rep.Problems, Problem{
			Stage: StageStream, Key: "stream:no_frames",
			Detail: strconv.Itoa(len(data)) + " bytes contained no complete frame",
			Fatal:  true, Err: ErrNoFrames,
		})
	}
	return rep
}

// onlyDelimiters reports whether b is nothing but frame delimiters.
func onlyDelimiters(b []byte) bool {
	for _, c := range b {
		if c != frame.Delimiter {
			return false
		}
	}
	return true
}

// noteTail records whatever followed the last complete frame.
func (d *Decoder) noteTail(rep *Report, data []byte, prevEnd int) {
	if prevEnd > len(data) {
		prevEnd = len(data)
	}
	tail := data[prevEnd:]
	if len(tail) == 0 {
		return
	}
	key, detail := "stream:trailing_garbage", strconv.Itoa(len(tail))+" trailing bytes with no delimiter"
	if i := bytes.IndexByte(tail, frame.Delimiter); i >= 0 {
		key = "stream:truncated_tail"
		detail = "frame opened at offset " + strconv.Itoa(prevEnd+i) +
			" was cut off after " + strconv.Itoa(len(tail)-i-1) + " bytes"
	}
	rep.Problems = append(rep.Problems, Problem{
		Stage: StageStream, Key: key, Detail: detail, Err: frame.ErrShortFrame,
	})
}

// Single decodes an input that is expected to hold whole frames, delimiters
// included, and is the engine behind the decode command.
//
// It differs from [Decoder.Stream] in one way: input that carries no delimiter
// at all is treated as a single frame's escaped contents rather than as an
// empty capture, because a hex string pasted out of a vendor's email routinely
// arrives without them.
func (d *Decoder) Single(source string, data []byte) *Report {
	if len(data) > 0 && !bytes.Contains(data, []byte{frame.Delimiter}) {
		rep := &Report{Source: source, Bytes: len(data)}
		rep.Frames = append(rep.Frames, d.Frame(data, 1, 0))
		rep.Problems = append(rep.Problems, Problem{
			Stage: StageStream, Key: "stream:no_delimiters",
			Detail: "input carries no 0x7E delimiter; decoded as one frame's contents",
			Err:    frame.ErrShortFrame,
		})
		return rep
	}
	return d.Stream(source, data)
}

// AsProblem extracts a [Problem] from an error, so callers can classify a
// returned error without string matching.
func AsProblem(err error) (Problem, bool) {
	var p Problem
	if errors.As(err, &p) {
		return p, true
	}
	return Problem{}, false
}
