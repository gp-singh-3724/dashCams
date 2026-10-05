package refdec

import (
	"fmt"
	"strconv"
	"time"
)

// OracleNormField is one field projected onto a purely textual, comparable
// form. A slice of these is the normalised comparison form: two
// implementations that agree produce identical slices, so a differential test
// can compare them with reflect.DeepEqual or diff them with [OracleDiff].
//
// The rendering rules are fixed, and an adapter projecting a production decoder
// onto this form must follow them exactly:
//
//   - Path is the dotted field path, for example "header.serial_no".
//   - Off and Len are byte offset and length within the UNESCAPED payload,
//     counting the first header byte as offset zero.
//   - Hex is the field's source bytes, lower-case hexadecimal, no separators.
//   - Value renders the decoded value: "true" or "false" for a bool; plain
//     decimal for every integer, unsigned or signed; a fixed six-decimal-place
//     figure for a float, so that 31.5 and 31.500000 never differ spuriously;
//     lower-case hexadecimal for a byte slice; the characters themselves for a
//     string; and RFC 3339 with the offset for a time.
type OracleNormField struct {
	// Path is the dotted field path.
	Path string
	// Off is the byte offset within the unescaped payload.
	Off int
	// Len is the length in bytes of the source span.
	Len int
	// Hex is the source bytes in lower-case hexadecimal.
	Hex string
	// Value is the rendered decoded value.
	Value string
}

// String renders the field as one diffable line.
func (f OracleNormField) String() string {
	return f.Path + " @" + strconv.Itoa(f.Off) + "+" + strconv.Itoa(f.Len) +
		" raw=" + f.Hex + " value=" + f.Value
}

// OracleNormalise projects a decoded frame onto the normalised comparison
// form. It emits, in this order: a small number of synthetic frame-level rows
// whose paths begin with "frame.", then every field in wire order, then one row
// per finding.
//
// The synthetic rows exist so that facts which are not fields in their own
// right, such as which header dialect was applied and how many input bytes the
// frame consumed, still take part in the comparison. An adapter for another
// implementation should emit the same synthetic rows or the differential test
// should filter them out; filtering is done by path prefix, which is why every
// synthetic path is prefixed.
//
// A nil frame projects to an empty slice rather than failing.
func OracleNormalise(f *OracleFrame) []OracleNormField {
	if f == nil {
		return []OracleNormField{}
	}
	out := make([]OracleNormField, 0, len(f.Fields)+len(f.Findings)+4)

	out = append(out,
		synth("frame.consumed", strconv.Itoa(f.Consumed)),
		synth("frame.dialect", string(f.Header.Dialect)),
		synth("frame.body_kind", f.BodyKind),
		synth("frame.checksum_ok", boolString(f.Checksum == f.ComputedChecksum)),
	)

	for _, field := range f.Fields {
		out = append(out, OracleNormField{
			Path:  field.Name,
			Off:   field.Offset,
			Len:   field.Len,
			Hex:   hexString(field.Bytes),
			Value: OracleRenderValue(field.Value),
		})
	}

	for i, finding := range f.Findings {
		out = append(out, synth("finding["+strconv.Itoa(i)+"]", finding))
	}
	return out
}

// OracleNormaliseFields projects a bare field slice, for callers that want to
// compare only the field tree and not the synthetic frame-level rows.
func OracleNormaliseFields(fields []OracleField) []OracleNormField {
	out := make([]OracleNormField, 0, len(fields))
	for _, field := range fields {
		out = append(out, OracleNormField{
			Path:  field.Name,
			Off:   field.Offset,
			Len:   field.Len,
			Hex:   hexString(field.Bytes),
			Value: OracleRenderValue(field.Value),
		})
	}
	return out
}

// OracleRenderValue renders one decoded value using this package's fixed
// rules. An adapter projecting another implementation should call it rather
// than reimplementing the rules, so that formatting can never be the reason
// two implementations appear to disagree.
func OracleRenderValue(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case bool:
		return boolString(t)
	case uint8:
		return strconv.FormatUint(uint64(t), 10)
	case uint16:
		return strconv.FormatUint(uint64(t), 10)
	case uint32:
		return strconv.FormatUint(uint64(t), 10)
	case uint64:
		return strconv.FormatUint(t, 10)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return strconv.FormatFloat(t, 'f', 6, 64)
	case string:
		return t
	case []byte:
		return hexString(t)
	case time.Time:
		return t.Format(time.RFC3339)
	default:
		return fmt.Sprintf("%v", v)
	}
}

// OracleDiff compares two normalised projections row by row and returns one
// human-readable line per difference. An empty result means the two agree
// exactly. want is conventionally the oracle's projection and got the other
// implementation's.
//
// Comparison is positional, because field order is itself part of what is being
// checked: a decoder that emits the right fields in the wrong order has a bug.
func OracleDiff(want, got []OracleNormField) []string {
	var diffs []string
	n := len(want)
	if len(got) > n {
		n = len(got)
	}
	for i := 0; i < n; i++ {
		switch {
		case i >= len(got):
			diffs = append(diffs, "row "+strconv.Itoa(i)+": missing, want "+want[i].String())
		case i >= len(want):
			diffs = append(diffs, "row "+strconv.Itoa(i)+": unexpected "+got[i].String())
		case want[i] != got[i]:
			diffs = append(diffs, "row "+strconv.Itoa(i)+":\n  want "+want[i].String()+"\n  got  "+got[i].String())
		}
	}
	return diffs
}

// synth builds a frame-level row, which has no byte span of its own.
func synth(path, value string) OracleNormField {
	return OracleNormField{Path: path, Off: -1, Len: 0, Hex: "", Value: value}
}

// boolString renders a bool the way the normalised form requires.
func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
