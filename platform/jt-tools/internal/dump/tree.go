package dump

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/dashcams/platform/jt-protocol/jt808/header"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
)

// WriteTree renders a report in the annotated per-field form.
//
// This rendering is the reason the tool exists. Everything a 72-hour audit
// needs to argue with a vendor is on one screen: the envelope arithmetic, the
// checksum as declared against as computed, the resolved protocol edition and
// whether the device's own version flag agreed with it, every body field with
// its byte offset and raw bytes, and a hex dump in which each of those fields
// is pointed at.
func WriteTree(w io.Writer, rep *Report) error {
	o := &out{w: w}
	writeReportHead(o, rep)
	for i := range rep.Frames {
		o.printf("\n")
		writeFrameTree(o, &rep.Frames[i])
	}
	writeStreamProblems(o, rep, "")
	return o.Err()
}

// writeReportHead renders the one-line description of the input.
func writeReportHead(o *out, rep *Report) {
	o.printf("capture %s: %d bytes, %d frame%s\n",
		rep.Source, rep.Bytes, len(rep.Frames), plural(len(rep.Frames)))
}

// writeFrameTree renders one frame in full.
func writeFrameTree(o *out, f *Frame) {
	writeFrameHead(o, f)
	writeEnvelope(o, f)
	writeHeaderBlock(o, f)
	writeBodyBlock(o, f)
	writeExtras(o, f)
	writeProblems(o, f.Problems, "  ")
	writeHexBlocks(o, f, "  ")
}

// writeFrameHead renders the frame's identity line.
func writeFrameHead(o *out, f *Frame) {
	o.printf("frame %d at offset 0x%s: %d bytes on the wire\n", f.Index, fmtOffset(int(f.Offset)), f.WireLen)
}

// writeEnvelope renders the framing arithmetic and the checksum.
func writeEnvelope(o *out, f *Frame) {
	stuffing := "no byte stuffing"
	if f.Stuffed {
		stuffing = strconv.Itoa(f.EscapedLen-f.UnescapedLen) + " stuffing byte" +
			plural(f.EscapedLen-f.UnescapedLen) + " removed"
	}
	o.printf("  envelope   %d escaped, %d unescaped, %s\n", f.EscapedLen, f.UnescapedLen, stuffing)
	if !f.ChecksumChecked {
		o.printf("  checksum   not checked: the frame is too short to carry one\n")
		return
	}
	verdict := "OK"
	if !f.Checksum.OK {
		verdict = "BAD"
	}
	o.printf("  checksum   declared %s, computed %s  %s\n",
		hexByte(f.Checksum.Declared), hexByte(f.Checksum.Computed), verdict)
}

// writeHeaderBlock renders the decoded header.
func writeHeaderBlock(o *out, f *Frame) {
	if f.Header == nil {
		o.printf("  header     not parsed\n")
		return
	}
	h := f.Header
	o.printf("  header     %s %s  %s\n", hexID(h.MsgID), f.MsgName, directionName(f.Direction))
	o.printf("             edition %s (%s)\n", dialectName(f.Detection.Resolved), detectionNote(f.Detection))

	line := "             terminal " + h.TerminalID
	if imei, ok := h.IMEI(); ok {
		line += "  imei " + imei
	}
	o.printf("%s\n", line)

	o.printf("             serial %d, header %d bytes, body %d bytes declared, encryption %s\n",
		h.SerialNo, f.HeaderLen, h.Props.BodyLen, h.Props.Encryption)
	if pkg, ok := h.Package(); ok {
		o.printf("             subpackage %d of %d\n", pkg.Index, pkg.Total)
	}
	if h.Props.Reserved {
		o.printf("             reserved properties bit 15 is set\n")
	}
	if h.Version == message.V2019 {
		o.printf("             protocol version byte %d\n", h.ProtocolVersion)
	}
}

// detectionNote explains how the edition was decided.
func detectionNote(d header.Detection) string {
	switch {
	case d.Ambiguous:
		return "not determined"
	case !d.CrossChecked:
		return "forced by profile"
	case d.Deviation():
		return "auto-detected, version flag DISAGREES"
	default:
		return "auto-detected, version flag agrees"
	}
}

// writeBodyBlock renders the message body's field trace.
func writeBodyBlock(o *out, f *Frame) {
	if f.Header == nil {
		return
	}
	kind := bodyTypeName(f.Body)
	if !f.Known {
		kind += " (identifier not registered; bytes preserved)"
	}
	o.printf("  body       %s, %d bytes declared, %d received\n", kind, f.BodyDeclaredLen, len(f.BodyBytes))
	if len(f.Fields) == 0 {
		if len(f.BodyBytes) > 0 {
			o.printf("             raw %s\n", truncate(hexString(f.BodyBytes), 64))
		}
		return
	}
	o.printf("    %-7s %-7s %4s  %-24s %-22s %s\n", "body", "frame", "len", "raw", "field", "value")
	for _, fl := range f.Fields {
		o.printf("    +%-6s 0x%-5s %4d  %-24s %-22s %s\n",
			fmtOffset(fl.Offset), fmtOffset(f.HeaderLen+fl.Offset), fl.Length,
			truncate(fl.Raw, 24), truncate(fl.Name, 22), truncate(printable(fl.Value), 40))
	}
}

// writeExtras renders the location-report TLV list and its mapping status.
func writeExtras(o *out, f *Frame) {
	if len(f.Extras) == 0 {
		return
	}
	o.printf("  extras     %d TLV%s\n", len(f.Extras), plural(len(f.Extras)))
	for _, e := range f.Extras {
		status := "UNMAPPED"
		if e.Mapped {
			status = e.Name
		}
		o.printf("    %s  %3d bytes  %-20s %s\n", hexByte(e.ID), e.Length, status, truncate(e.Raw, 32))
	}
}

// writeProblems renders a frame's findings.
func writeProblems(o *out, problems []Problem, indent string) {
	if len(problems) == 0 {
		return
	}
	o.printf("%sfindings   %d\n", indent, len(problems))
	for _, p := range problems {
		mark := "!"
		if p.Fatal {
			mark = "X"
		}
		o.printf("%s  %s %-40s %s\n", indent, mark, p.Key, p.Detail)
	}
}

// writeStreamProblems renders findings about the stream rather than any one
// frame.
func writeStreamProblems(o *out, rep *Report, indent string) {
	if len(rep.Problems) == 0 {
		return
	}
	o.printf("\n%sstream findings\n", indent)
	for _, p := range rep.Problems {
		mark := "!"
		if p.Fatal {
			mark = "X"
		}
		o.printf("%s  %s %-40s %s\n", indent, mark, p.Key, p.Detail)
	}
}

// bodyTypeName renders the Go type of a decoded body without its package
// qualifier, which is the name a reader recognises from the specification.
func bodyTypeName(b message.Body) string {
	if b == nil {
		return "none"
	}
	name := fmt.Sprintf("%T", b)
	name = strings.TrimPrefix(name, "*")
	if i := strings.LastIndex(name, "."); i >= 0 {
		name = name[i+1:]
	}
	return name
}

// directionName renders a travel direction.
func directionName(d message.Direction) string {
	switch d {
	case message.Uplink:
		return "uplink"
	case message.Downlink:
		return "downlink"
	case message.DirectionUnspecified:
		return "direction unspecified"
	default:
		return "direction unspecified"
	}
}

// plural returns the plural suffix for n.
func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
