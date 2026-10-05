package dump

import (
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

// bytesPerRow is the width of a hex dump row.
const bytesPerRow = 16

// markerAlphabet labels regions in the annotated hex dump. It cycles, which is
// harmless: the legend printed underneath lists ranges in order, so a repeated
// letter is never ambiguous within the run of bytes it sits above.
const markerAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

// out is a writer that accumulates its first error, so that a renderer is
// straight-line code with a single error check at the end. It is the same
// sticky-error shape the protocol codec uses, for the same reason.
type out struct {
	w   io.Writer
	err error
}

// printf writes a formatted line unless a previous write already failed.
func (o *out) printf(format string, args ...any) {
	if o.err != nil {
		return
	}
	if _, err := fmt.Fprintf(o.w, format, args...); err != nil {
		o.err = fmt.Errorf("%w: %w", ErrWrite, err)
	}
}

// Err returns the first write failure, or nil.
func (o *out) Err() error { return o.err }

// hexString renders bytes as lower-case hexadecimal with no separators.
func hexString(b []byte) string { return hex.EncodeToString(b) }

// WriteHex renders every frame in a report as an annotated hex dump.
//
// This is the -format hex rendering: the wire bytes, the unescaped bytes, and
// underneath each row a marker line attributing every byte to a named field.
func WriteHex(w io.Writer, rep *Report) error {
	o := &out{w: w}
	writeReportHead(o, rep)
	for i := range rep.Frames {
		f := &rep.Frames[i]
		o.printf("\n")
		writeFrameHead(o, f)
		writeHexBlocks(o, f, "  ")
		writeProblems(o, f.Problems, "  ")
	}
	writeStreamProblems(o, rep, "")
	return o.Err()
}

// writeHexBlocks renders the wire form and the annotated unescaped form.
func writeHexBlocks(o *out, f *Frame, indent string) {
	if f.Stuffed && len(f.Wire) > 0 {
		o.printf("%swire bytes, byte stuffing applied (%d bytes between delimiters)\n", indent, len(f.Wire))
		writeRawDump(o, f.Wire, indent+"  ")
	}
	if len(f.Unescaped) == 0 {
		return
	}
	o.printf("%sunescaped frame, %d bytes: header, body, checksum\n", indent, len(f.Unescaped))
	writeAnnotatedDump(o, f.Unescaped, f.Regions, indent+"  ")
}

// writeRawDump renders a plain hex dump with no annotation.
func writeRawDump(o *out, b []byte, indent string) {
	for off := 0; off < len(b); off += bytesPerRow {
		end := min(off+bytesPerRow, len(b))
		o.printf("%s%s  %s  |%s|\n", indent, fmtOffset(off), hexRow(b[off:end]), asciiRow(b[off:end]))
	}
}

// writeAnnotatedDump renders a hex dump with a marker line under each row and a
// legend mapping each marker to a named byte range.
//
// The marker line is what makes a deviation pointable: "your device puts the
// wrong byte at offset 0x0012, which is the third byte of the terminal
// identifier" is an argument a vendor can act on, and it is read directly off
// this dump.
func writeAnnotatedDump(o *out, b []byte, regions []Region, indent string) {
	markers, legend := markerMap(b, regions)
	for off := 0; off < len(b); off += bytesPerRow {
		end := min(off+bytesPerRow, len(b))
		o.printf("%s%s  %s  |%s|\n", indent, fmtOffset(off), hexRow(b[off:end]), asciiRow(b[off:end]))
		o.printf("%s      %s\n", indent, markerRow(markers[off:end]))
	}
	if len(legend) == 0 {
		return
	}
	o.printf("%slegend\n", indent)
	for _, e := range legend {
		line := fmt.Sprintf("%s  %c  %s-%s  %-9s %-18s",
			indent, e.marker, fmtOffset(e.region.Start), fmtOffset(e.region.End-1),
			e.region.Kind, e.region.Label)
		if e.region.Value != "" {
			line += " = " + truncate(printable(e.region.Value), 48)
		}
		line = strings.TrimRight(line, " ")
		o.printf("%s\n", line)
	}
}

// legendEntry pairs a marker character with the region it labels.
type legendEntry struct {
	marker byte
	region Region
}

// markerMap assigns a marker character to every byte covered by a region.
func markerMap(b []byte, regions []Region) ([]byte, []legendEntry) {
	markers := make([]byte, len(b))
	for i := range markers {
		markers[i] = ' '
	}
	legend := make([]legendEntry, 0, len(regions))
	next := 0
	for _, r := range regions {
		if r.Start >= r.End || r.Start >= len(b) {
			continue
		}
		m := markerAlphabet[next%len(markerAlphabet)]
		next++
		end := min(r.End, len(b))
		for i := r.Start; i < end; i++ {
			markers[i] = m
		}
		legend = append(legend, legendEntry{marker: m, region: r})
	}
	return markers, legend
}

// hexRow renders up to [bytesPerRow] bytes, padded so rows align.
func hexRow(b []byte) string {
	var sb strings.Builder
	sb.Grow(bytesPerRow*3 + 1)
	for i := range bytesPerRow {
		if i == bytesPerRow/2 {
			sb.WriteByte(' ')
		}
		if i < len(b) {
			fmt.Fprintf(&sb, "%02x ", b[i])
			continue
		}
		sb.WriteString("   ")
	}
	return sb.String()
}

// markerRow renders the marker characters under a hex row, aligned with it.
func markerRow(m []byte) string {
	var sb strings.Builder
	sb.Grow(bytesPerRow*3 + 1)
	for i := range bytesPerRow {
		if i == bytesPerRow/2 {
			sb.WriteByte(' ')
		}
		if i < len(m) {
			sb.WriteByte(m[i])
			sb.WriteString("  ")
			continue
		}
		sb.WriteString("   ")
	}
	return strings.TrimRight(sb.String(), " ")
}

// asciiRow renders the printable-ASCII column.
func asciiRow(b []byte) string {
	var sb strings.Builder
	sb.Grow(bytesPerRow)
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			sb.WriteByte('.')
			continue
		}
		sb.WriteByte(c)
	}
	for i := len(b); i < bytesPerRow; i++ {
		sb.WriteByte(' ')
	}
	return sb.String()
}

// printable replaces control characters so that a decoded string cannot break
// the alignment of a rendered table or move the terminal's cursor. Protocol
// text is device input, and device input is not to be trusted with a terminal.
func printable(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7F {
			b.WriteByte('.')
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimRight(b.String(), " ")
}

// truncate shortens s for a single-line rendering.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
