package profile

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
)

// ExtraType is the wire type an [Extra] declares for a location-report TLV.
//
// It is a named type rather than a bare string so that every switch over it is
// checked for exhaustiveness. A new wire type must then fail the build in each
// place that decides what a TLV means, rather than silently falling through to
// the opaque rendering — which is the exact failure this file exists to fix.
type ExtraType string

// Wire types an [Extra] may declare. The scalar three are big-endian unsigned
// integers, matching every other field in JT/T 808.
const (
	// ExtraTypeUnspecified is a TLV the profile names but does not yet claim
	// to understand. It renders as hex, which is honest: the author has said
	// what the item is called and nothing about its layout.
	ExtraTypeUnspecified ExtraType = ""
	// ExtraTypeU8 is a one-byte unsigned integer.
	ExtraTypeU8 ExtraType = "u8"
	// ExtraTypeU16 is a two-byte big-endian unsigned integer.
	ExtraTypeU16 ExtraType = "u16"
	// ExtraTypeU32 is a four-byte big-endian unsigned integer.
	ExtraTypeU32 ExtraType = "u32"
	// ExtraTypeBytes is deliberately opaque data, rendered as hex. Some
	// vendor TLVs really are blobs, and hex is the only lossless rendering.
	ExtraTypeBytes ExtraType = "bytes"
	// ExtraTypeStruct is a composite value whose layout no scalar type can
	// express, so it is meaningless without a Decoder. The pair is enforced
	// at compile time: a struct with no decoder is a promise the profile can
	// never keep, and that is a load-time error rather than a finding on
	// every packet forever.
	ExtraTypeStruct ExtraType = "struct"
)

// Extra decoding failures. Both are wrapped, so callers classify with
// [errors.Is] rather than by matching message text.
var (
	// ErrExtraLength indicates a TLV whose length contradicts its declared
	// wire type. It describes the device, not the profile: a vendor sending
	// three bytes for a declared u32 is deviating, and that must be visible.
	ErrExtraLength = errors.New("profile: extra length mismatch")

	// ErrExtraUndecodable indicates the profile declared a decoding this
	// build cannot perform — an unregistered decoder, or a wire type this
	// binary does not know. It describes the deployment, not the device.
	ErrExtraUndecodable = errors.New("profile: extra not decodable")
)

// Decode renders one TLV value under the meaning e declares.
//
// The contract is total: it returns a usable string for every input. On any
// error the string is the hex encoding of raw, so the bytes stay recoverable
// and the caller can record a finding without losing the observation. Nothing
// this function sees is ever discarded, which is the same rule the rest of the
// decode path follows — an unexplained item is recorded, never dropped.
//
// The returned string carries no unit. Consumers parse these values (plot an
// odometer, difference two fuel readings), and " km" appended to every one of
// them would force each of them to strip a suffix that [Extra.Unit] already
// states, in a profile whose id and version are stamped on the very same
// event. The number is the data; the unit is metadata, and it belongs where
// metadata that never varies per-packet belongs.
func (e Extra) Decode(raw []byte) (string, error) {
	switch e.Type {
	// The width travels with the type rather than being looked up, so that
	// adding a wire type means adding one arm here and the compiler finding
	// every other place that has to learn about it.
	case ExtraTypeU8:
		return e.decodeScalar(raw, 1)
	case ExtraTypeU16:
		return e.decodeScalar(raw, 2)
	case ExtraTypeU32:
		return e.decodeScalar(raw, 4)

	case ExtraTypeUnspecified, ExtraTypeBytes:
		return hex.EncodeToString(raw), nil

	case ExtraTypeStruct:
		dec, ok := LookupExtraDecoder(e.Decoder)
		if !ok {
			return hex.EncodeToString(raw), fmt.Errorf(
				"%w: %q names decoder %q, which this build does not register",
				ErrExtraUndecodable, e.Name, e.Decoder)
		}
		s, err := dec(raw)
		if err != nil {
			return hex.EncodeToString(raw), fmt.Errorf(
				"%w: %q: decoder %q: %w", ErrExtraUndecodable, e.Name, e.Decoder, err)
		}
		return s, nil

	default:
		return hex.EncodeToString(raw), fmt.Errorf(
			"%w: %q declares wire type %q, which this build does not know",
			ErrExtraUndecodable, e.Name, e.Type)
	}
}

// decodeScalar reads raw as a want-byte big-endian unsigned integer, scales it
// and renders it.
//
// The length is checked for equality, not sufficiency: a declared u32 arriving
// with five bytes is as much a vendor deviation as one arriving with three, and
// quietly consuming the first four would hide it. The read itself goes through
// [codec.Reader] so that TLV values and message bodies cannot drift apart on
// endianness or on what a short read means.
func (e Extra) decodeScalar(raw []byte, want int) (string, error) {
	if len(raw) != want {
		return hex.EncodeToString(raw), fmt.Errorf(
			"%w: %q declares %s (%d byte(s)) but the TLV carries %d",
			ErrExtraLength, e.Name, e.Type, want, len(raw))
	}

	r := codec.NewReader(raw, nil).Field(e.Name)
	var v uint64
	switch want {
	case 1:
		v = uint64(r.U8())
	case 2:
		v = uint64(r.U16())
	default:
		v = uint64(r.U32())
	}
	// Unreachable while the three call sites above are the only ones: the
	// length check guarantees the reader has exactly what it consumes. It
	// stays because a fourth width added carelessly would otherwise decode as
	// a silent zero, which is the failure mode this whole file exists to stop.
	if err := r.Err(); err != nil {
		return hex.EncodeToString(raw), fmt.Errorf("%w: %q: %w", ErrExtraLength, e.Name, err)
	}

	s, err := formatScaled(v, e.Scale)
	if err != nil {
		return hex.EncodeToString(raw), fmt.Errorf("%w: %q: %w", ErrExtraUndecodable, e.Name, err)
	}
	return s, nil
}

// formatScaled renders v*scale as a decimal string.
//
// Two properties are load-bearing:
//
// A zero scale means "unscaled", never "multiply by zero". A profile author
// who omits scale has said nothing about scaling, and YAML gives an omitted
// float the zero value; reading that as a factor would zero every odometer on
// the fleet and look entirely plausible while doing it.
//
// The rendering is exact. An unscaled value never touches float64 at all, so a
// u32 near 2^32 survives intact. A scaled value is rounded to exactly as many
// decimal places as the declared scale has: the product of an integer and a
// scale with d decimal places has at most d decimal places, so rounding the
// float64 product to d recovers that decimal exactly and 3 * 0.1 prints "0.3"
// rather than "0.30000000000000004". Trailing zeros are then trimmed so that
// 1000 * 0.1 reads "100" and not "100.0".
func formatScaled(v uint64, scale float64) (string, error) {
	// One is spelled out alongside zero because it is the other way an author
	// says "unscaled", and it must take the exact-integer path too.
	if scale == 0 || scale == 1 {
		return strconv.FormatUint(v, 10), nil
	}
	if math.IsNaN(scale) || math.IsInf(scale, 0) {
		return "", fmt.Errorf("scale %v is not a finite number", scale)
	}
	// Validation refuses a negative scale at load; this is the second line of
	// defence for an [Extra] built in code rather than loaded from YAML. Every
	// wire type here is unsigned, so a negative factor cannot be honoured — and
	// honouring it silently would mean a fleet of odometers counting backwards.
	if scale < 0 {
		return "", fmt.Errorf("scale %v is negative, which would negate an unsigned reading", scale)
	}
	product := float64(v) * scale
	if math.IsNaN(product) || math.IsInf(product, 0) {
		return "", fmt.Errorf("value %d scaled by %v overflows a float64", v, scale)
	}
	return trimTrailingZeros(strconv.FormatFloat(product, 'f', fractionDigits(scale), 64)), nil
}

// fractionDigits returns the number of decimal places in f's shortest
// representation that round-trips, which is the author's own decimal spelling
// of the scale: 0.1 gives 1, 1e-7 gives 7, 2 gives 0.
func fractionDigits(f float64) int {
	s := strconv.FormatFloat(f, 'f', -1, 64)
	dot := strings.IndexByte(s, '.')
	if dot < 0 {
		return 0
	}
	return len(s) - dot - 1
}

// trimTrailingZeros removes the trailing zeros, and then a bare trailing point,
// from a fixed-point decimal. It leaves integers untouched, so "1000" keeps its
// zeros while "100.0" becomes "100".
func trimTrailingZeros(s string) string {
	if !strings.Contains(s, ".") {
		return s
	}
	return strings.TrimSuffix(strings.TrimRight(s, "0"), ".")
}

// ExtraDecoder renders a composite TLV value.
//
// It returns a string because that is what [canonical.Position.Extras] carries;
// a decoder for a structured value is expected to produce something a consumer
// can parse, such as a compact key=value list.
type ExtraDecoder func(raw []byte) (string, error)

// extraDecoders holds the decoders this build supplies, keyed by the name a
// profile uses to name one.
//
// A decoder is code, not configuration: the YAML can name one but cannot
// contain one, so the binary has to supply it and the two are bound by name.
// That is the same arrangement as a SQL driver, and it has the same
// consequence — a profile naming a decoder this build never registered is a
// deployment gap. It surfaces as a finding on the packets that hit it rather
// than as hex that looks like a deliberate choice.
var extraDecoders sync.Map // map[string]ExtraDecoder

// RegisterExtraDecoder makes d available to profiles that name it.
//
// It is meant to be called during initialisation. Re-registering a name is an
// error rather than an overwrite, because two decoders answering to one name
// would make a profile's meaning depend on package initialisation order.
func RegisterExtraDecoder(name string, d ExtraDecoder) error {
	if name == "" {
		return fmt.Errorf("%w: extra decoder registered under an empty name", ErrInvalidProfile)
	}
	if d == nil {
		return fmt.Errorf("%w: extra decoder %q is nil", ErrInvalidProfile, name)
	}
	if _, loaded := extraDecoders.LoadOrStore(name, d); loaded {
		return fmt.Errorf("%w: extra decoder %q is already registered", ErrInvalidProfile, name)
	}
	return nil
}

// LookupExtraDecoder returns the decoder registered under name.
func LookupExtraDecoder(name string) (ExtraDecoder, bool) {
	v, ok := extraDecoders.Load(name)
	if !ok {
		return nil, false
	}
	d, ok := v.(ExtraDecoder)
	return d, ok
}

// validateExtras reports every way the extras table declares something that
// cannot be honoured.
//
// The point of validating here is that a profile is loaded once and decoded
// against millions of times. A contradiction caught at load is one error; the
// same contradiction caught at decode is a finding per packet per device.
func validateExtras(p Profile, add func(string, ...any)) {
	byName := make(map[string]uint8, len(p.Extras))
	for _, id := range sortedExtraIDs(p.Extras) {
		e := p.Extras[id]
		if e.Name == "" {
			add("extras 0x%02X has no name, so its value could only surface under the raw identifier", id)
		} else if prev, dup := byName[e.Name]; dup {
			// The decoded extras are keyed by name, so two ids sharing one
			// name means whichever decodes second wins — and map iteration
			// makes that a coin flip rather than a rule.
			add("extras 0x%02X and 0x%02X both surface as %q; one would silently overwrite the other",
				prev, id, e.Name)
		} else {
			byName[e.Name] = id
		}

		if math.IsNaN(e.Scale) || math.IsInf(e.Scale, 0) {
			add("extras 0x%02X (%s) declares scale %v, which is not a finite number", id, e.Name, e.Scale)
			continue
		}
		// A negative scale flips the sign of every reading this TLV ever
		// produces. The wire types are all UNSIGNED, so there is no quantity a
		// negative factor could legitimately express — but a mistyped "-0.1"
		// compiles, and a fleet-wide odometer that counts downwards looks like
		// a device fault rather than a profile typo. Refuse it at load, where
		// it costs one error, instead of at decode, where it costs nothing at
		// all because nobody can tell.
		if e.Scale < 0 {
			add("extras 0x%02X (%s) declares scale %v; a negative factor silently negates every reading "+
				"of an unsigned field", id, e.Name, e.Scale)
			continue
		}

		switch e.Type {
		case ExtraTypeU8, ExtraTypeU16, ExtraTypeU32:
			if e.Decoder != "" {
				add("extras 0x%02X (%s) is a %s but names decoder %q; a decoder describes a struct, not a scalar",
					id, e.Name, e.Type, e.Decoder)
			}
		case ExtraTypeUnspecified, ExtraTypeBytes:
			if e.Decoder != "" {
				add("extras 0x%02X (%s) names decoder %q but is not declared a struct, so the decoder would never run",
					id, e.Name, e.Decoder)
			}
			if e.Scale != 0 {
				add("extras 0x%02X (%s) declares scale %v on opaque bytes, which have no number to scale",
					id, e.Name, e.Scale)
			}
		case ExtraTypeStruct:
			if e.Decoder == "" {
				add("extras 0x%02X (%s) is a struct with no decoder, so its layout is undecodable by construction",
					id, e.Name)
			}
			if e.Scale != 0 {
				add("extras 0x%02X (%s) declares scale %v on a struct, which has no single number to scale",
					id, e.Name, e.Scale)
			}
		default:
			add("extras 0x%02X (%s) declares type %q, which is not u8, u16, u32, bytes or struct",
				id, e.Name, e.Type)
		}
	}
}

// sortedExtraIDs returns the TLV identifiers in ascending order, so that a
// profile with two problems reports them in the same order every run. Map
// iteration order would otherwise make the validation output unstable, which
// is miserable to diff in review and impossible to assert on in a test.
func sortedExtraIDs(m map[uint8]Extra) []uint8 {
	ids := make([]uint8, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}
