package body_test

import (
	"bytes"
	"math"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/jt808/message/body"
)

// locBody assembles the fixed 28-byte portion of a location report.
func locBody(alarm, status, lat, lon uint32, alt, speed, dir uint16, bcdTime []byte) []byte {
	out := make([]byte, 0, body.LocationFixedLen)
	be32 := func(v uint32) { out = append(out, byte(v>>24), byte(v>>16), byte(v>>8), byte(v)) }
	be16 := func(v uint16) { out = append(out, byte(v>>8), byte(v)) }

	be32(alarm)
	be32(status)
	be32(lat)
	be32(lon)
	be16(alt)
	be16(speed)
	be16(dir)
	return append(out, bcdTime...)
}

// nagpurTime is 2026-08-19 14:30:00 as BCD, the form a device emits.
var nagpurTime = []byte{0x26, 0x08, 0x19, 0x14, 0x30, 0x00}

func decodeLocation(t *testing.T, raw []byte, ctx message.Context) *body.UpLocation {
	t.Helper()
	var m body.UpLocation
	r := codec.NewReader(raw, nil)
	m.DecodeBody(r, ctx)
	if err := r.Err(); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return &m
}

func TestLocationFixedFields(t *testing.T) {
	t.Parallel()

	// 21.1458 N, 79.0882 E — Nagpur, on NH44.
	const latRaw, lonRaw = 21145800, 79088200
	raw := locBody(0x0000_0001, body.StatusACCOn|body.StatusFixed,
		latRaw, lonRaw, 310, 604, 87, nagpurTime)

	m := decodeLocation(t, raw, message.Context{})

	if got := m.Latitude(); math.Abs(got-21.1458) > 1e-9 {
		t.Errorf("Latitude = %v, want 21.1458", got)
	}
	if got := m.Longitude(); math.Abs(got-79.0882) > 1e-9 {
		t.Errorf("Longitude = %v, want 79.0882", got)
	}
	if got := m.SpeedKPH(); math.Abs(got-60.4) > 1e-9 {
		t.Errorf("SpeedKPH = %v, want 60.4", got)
	}
	if m.HeadingDeg != 87 {
		t.Errorf("HeadingDeg = %d, want 87", m.HeadingDeg)
	}
	if m.AltitudeM != 310 {
		t.Errorf("AltitudeM = %d, want 310", m.AltitudeM)
	}
	if !m.Fixed() {
		t.Error("Fixed() = false, want true")
	}
	if !m.ACCOn() {
		t.Error("ACCOn() = false, want true")
	}
}

// TestLocationHemisphereBits pins the trap that the protocol stores coordinates
// as unsigned magnitudes and puts the hemisphere in the status word. Ignoring
// those bits silently mirrors a vehicle across the equator or the meridian.
func TestLocationHemisphereBits(t *testing.T) {
	t.Parallel()

	const latRaw, lonRaw = 21145800, 79088200

	tests := []struct {
		name             string
		status           uint32
		wantLat, wantLon float64
	}{
		{name: "north_east", status: body.StatusFixed, wantLat: 21.1458, wantLon: 79.0882},
		{name: "south_east", status: body.StatusFixed | body.StatusSouthLatitude, wantLat: -21.1458, wantLon: 79.0882},
		{name: "north_west", status: body.StatusFixed | body.StatusWestLongitude, wantLat: 21.1458, wantLon: -79.0882},
		{
			name:    "south_west",
			status:  body.StatusFixed | body.StatusSouthLatitude | body.StatusWestLongitude,
			wantLat: -21.1458, wantLon: -79.0882,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			raw := locBody(0, tt.status, latRaw, lonRaw, 0, 0, 0, nagpurTime)
			m := decodeLocation(t, raw, message.Context{})

			if got := m.Latitude(); math.Abs(got-tt.wantLat) > 1e-9 {
				t.Errorf("Latitude = %v, want %v", got, tt.wantLat)
			}
			if got := m.Longitude(); math.Abs(got-tt.wantLon) > 1e-9 {
				t.Errorf("Longitude = %v, want %v", got, tt.wantLon)
			}
		})
	}
}

// TestLocationTimezone is the 2.5-hour trap. The protocol carries no timezone,
// vendor firmware defaults to Beijing time, and the fleet is in India. A wrong
// profile zone shifts every trip and every alarm.
func TestLocationTimezone(t *testing.T) {
	t.Parallel()

	raw := locBody(0, body.StatusFixed, 0, 0, 0, 0, 0, nagpurTime)

	// No profile: the decode must fall back to UTC, so an unconfigured decode
	// is obviously unconverted rather than plausibly wrong.
	utc := decodeLocation(t, raw, message.Context{})
	want := time.Date(2026, 8, 19, 14, 30, 0, 0, time.UTC)
	if !utc.Time.Equal(want) {
		t.Errorf("no-profile time = %v, want %v", utc.Time, want)
	}
}

func TestLocationTLVs(t *testing.T) {
	t.Parallel()

	extras := []byte{
		0x01, 0x04, 0x00, 0x01, 0x86, 0xA0, // mileage
		0x30, 0x01, 0x1C, // rssi
		0xE7, 0x02, 0xDE, 0xAD, // vendor-defined, unknown to any profile
	}
	raw := append(locBody(0, body.StatusFixed, 0, 0, 0, 0, 0, nagpurTime), extras...)

	m := decodeLocation(t, raw, message.Context{})
	if len(m.Extras) != 3 {
		t.Fatalf("decoded %d extras, want 3", len(m.Extras))
	}

	// An unrecognised vendor extra must survive decoding. Dropping it is how a
	// vendor extension stays invisible for a quarter.
	last := m.Extras[2]
	if last.ID != 0xE7 || !bytes.Equal(last.Value, []byte{0xDE, 0xAD}) {
		t.Errorf("unknown TLV = %+v, want id 0xE7 value dead", last)
	}
}

func TestLocationRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "no_extras", raw: locBody(1, 3, 21145800, 79088200, 310, 604, 87, nagpurTime)},
		{
			name: "with_extras",
			raw: append(locBody(0, 2, 1, 2, 3, 4, 5, nagpurTime),
				0x01, 0x04, 0x00, 0x01, 0x86, 0xA0, 0xE7, 0x02, 0xDE, 0xAD),
		},
		{
			name: "zero_length_tlv",
			raw:  append(locBody(0, 2, 0, 0, 0, 0, 0, nagpurTime), 0x2A, 0x00),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := decodeLocation(t, tt.raw, message.Context{})

			w := codec.NewWriter(nil, nil)
			m.EncodeBody(w, message.Context{})
			if err := w.Err(); err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(w.Bytes(), tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", w.Bytes(), tt.raw)
			}
		})
	}
}

// TestLocationTruncation walks a cut point across the whole body.
//
// A prefix shorter than the fixed portion must always fail. Beyond that the
// TLV list is open-ended, so a prefix ending exactly on a TLV boundary is a
// legitimately complete report — the 28-byte case is a location with no extras
// at all, which real devices send. Where a prefix does decode, it must
// round-trip exactly, which is the stronger property anyway.
func TestLocationTruncation(t *testing.T) {
	t.Parallel()

	full := append(locBody(1, 3, 21145800, 79088200, 310, 604, 87, nagpurTime),
		0x01, 0x04, 0x00, 0x01, 0x86, 0xA0)

	for cut := range len(full) {
		prefix := full[:cut]

		var m body.UpLocation
		r := codec.NewReader(prefix, nil)
		m.DecodeBody(r, message.Context{})

		if cut < body.LocationFixedLen {
			if r.Err() == nil {
				t.Errorf("decode of %d-byte prefix succeeded; the fixed portion needs %d bytes",
					cut, body.LocationFixedLen)
			}
			continue
		}
		if r.Err() != nil {
			continue // a prefix cutting into a TLV: failing is correct
		}

		w := codec.NewWriter(nil, nil)
		m.EncodeBody(w, message.Context{})
		if err := w.Err(); err != nil {
			t.Errorf("%d-byte prefix decoded but failed to re-encode: %v", cut, err)
			continue
		}
		if !bytes.Equal(w.Bytes(), prefix) {
			t.Errorf("%d-byte prefix decoded but did not round-trip\n got % X\nwant % X",
				cut, w.Bytes(), prefix)
		}
	}
}

// TestLocationLyingTLVLength covers the case a hostile or broken device can
// reach: a TLV that declares more bytes than the body holds.
func TestLocationLyingTLVLength(t *testing.T) {
	t.Parallel()

	raw := append(locBody(0, 2, 0, 0, 0, 0, 0, nagpurTime), 0x01, 0xFF, 0x00)

	var m body.UpLocation
	r := codec.NewReader(raw, nil)
	m.DecodeBody(r, message.Context{})
	if r.Err() == nil {
		t.Error("a TLV longer than the remaining body was accepted")
	}
}

func TestLocationBatchRoundTrip(t *testing.T) {
	t.Parallel()

	item := locBody(0, 3, 21145800, 79088200, 310, 604, 87, nagpurTime)

	raw := make([]byte, 0, 3+(2+len(item))*2)
	raw = append(raw, 0x00, 0x02, byte(body.BatchTypeBlindSpot))
	for range 2 {
		raw = append(raw, byte(len(item)>>8), byte(len(item)))
		raw = append(raw, item...)
	}

	var m body.UpLocationBatch
	r := codec.NewReader(raw, nil)
	m.DecodeBody(r, message.Context{})
	if err := r.Err(); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if m.Type != body.BatchTypeBlindSpot {
		t.Errorf("Type = %v, want blind_spot", m.Type)
	}
	if len(m.Items) != 2 {
		t.Fatalf("decoded %d items, want 2", len(m.Items))
	}
	if got := m.Items[0].SpeedKPH(); math.Abs(got-60.4) > 1e-9 {
		t.Errorf("item speed = %v, want 60.4", got)
	}

	w := codec.NewWriter(nil, nil)
	m.EncodeBody(w, message.Context{})
	if err := w.Err(); err != nil {
		t.Fatalf("encode: %v", err)
	}
	if !bytes.Equal(w.Bytes(), raw) {
		t.Errorf("round trip\n got % X\nwant % X", w.Bytes(), raw)
	}
}

// TestLocationBatchLyingItemLength ensures one bad record cannot consume the
// records after it: each is decoded through its own bounded reader.
func TestLocationBatchLyingItemLength(t *testing.T) {
	t.Parallel()

	raw := []byte{0x00, 0x01, 0x00, 0xFF, 0xFF, 0x01, 0x02}

	var m body.UpLocationBatch
	r := codec.NewReader(raw, nil)
	m.DecodeBody(r, message.Context{})
	if r.Err() == nil {
		t.Error("an item longer than the remaining body was accepted")
	}
}

// FuzzDecodeLocation asserts the invariant the gateway depends on: arbitrary
// bytes never panic the decoder. Devices share an APN and can send anything,
// and a panic here takes down every session on the node.
func FuzzDecodeLocation(f *testing.F) {
	f.Add(locBody(1, 3, 21145800, 79088200, 310, 604, 87, nagpurTime))
	f.Add(append(locBody(0, 2, 0, 0, 0, 0, 0, nagpurTime), 0x01, 0xFF))
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xFF}, 64))

	f.Fuzz(func(t *testing.T, b []byte) {
		ctx := message.Context{}

		var loc body.UpLocation
		fuzzRoundTrip(t, "0x0200 location", &loc, ctx, b)

		var batch body.UpLocationBatch
		fuzzRoundTrip(t, "0x0704 location batch", &batch, ctx, b)
	})
}
