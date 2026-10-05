package body

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// dnTestLoc is the vendor default zone: BCD timestamps carry no offset, so the
// tests pin one that is not UTC to catch a decoder that quietly assumes it is.
var dnTestLoc = time.FixedZone("UTC+8", 8*3600)

// dnTestCtx returns a decode context for the given edition, with a profile
// whose timezone is dnTestLoc.
func dnTestCtx(v message.Version) message.Context {
	return message.Context{Profile: &profile.Compiled{Timezone: dnTestLoc}, Version: v}
}

// dnHex decodes a hex literal, failing the test on a malformed one.
func dnHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex literal %q: %v", s, err)
	}
	return b
}

// dnCase is one wire body to exercise.
type dnCase struct {
	// name identifies the case.
	name string
	// id is the message identifier, which must be registered.
	id uint16
	// version is the protocol edition to decode under.
	version message.Version
	// wire is the body, hex encoded.
	wire string
	// validPrefixes lists the truncation lengths, other than the full length,
	// at which the body is still legitimately decodable: bodies with an
	// optional tail or a trailing rest-of-body text field have several. Every
	// other truncation must set the reader's error.
	validPrefixes []int
}

// dnCases is the corpus every downlink message is exercised against.
//
//nolint:gochecknoglobals // a test fixture, read-only
var dnCases = []dnCase{
	{name: "0x8001 platform general response", id: 0x8001, wire: "0001800200"},
	{name: "0x8001 unsupported", id: 0x8001, wire: "00ff010003"},
	{name: "0x8003 retransmission request", id: 0x8003, wire: "12340200010002"},
	{name: "0x8003 empty index list", id: 0x8003, wire: "123400"},
	{
		name: "0x8100 registration ok with auth code", id: 0x8100,
		wire: "00050041555448", validPrefixes: []int{3, 4, 5, 6},
	},
	{name: "0x8100 registration ok empty auth code", id: 0x8100, wire: "000500"},
	{name: "0x8100 registration refused", id: 0x8100, wire: "000502"},
	{
		name: "0x8103 set parameters", id: 0x8103,
		wire: "02" + "00000001" + "04" + "0000003c" + "00000013" + "09" + "3139322e302e322e31",
	},
	{name: "0x8103 no parameters", id: 0x8103, wire: "00"},
	{name: "0x8104 query all parameters", id: 0x8104, wire: ""},
	{name: "0x8106 query specified parameters", id: 0x8106, wire: "020000000100000013"},
	{name: "0x8106 empty list", id: 0x8106, wire: "00"},
	{name: "0x8107 query attributes", id: 0x8107, wire: ""},
	{name: "0x8105 reset without parameter", id: 0x8105, wire: "04"},
	{
		name: "0x8105 connect to specified server", id: 0x8105,
		wire: "02" + "686f73743b31", validPrefixes: []int{1, 2, 3, 4, 5, 6},
	},
	{
		name: "0x8108 upgrade package 2013", id: 0x8108, version: message.V2013,
		wire: "00" + "4142434445" + "03" + "312e30" + "00000004" + "deadbeef",
	},
	{
		name: "0x8108 upgrade package 2019", id: 0x8108, version: message.V2019,
		wire: "00" + "4142434445000000000000" + "03" + "312e30" + "00000004" + "deadbeef",
	},
	{
		name: "0x8108 empty package", id: 0x8108, version: message.V2013,
		wire: "0c" + "4142434445" + "00" + "00000000",
	},
	{name: "0x8201 query location", id: 0x8201, wire: ""},
	{name: "0x8202 temporary tracking", id: 0x8202, wire: "001e0000003c"},
	{name: "0x8202 stop tracking", id: 0x8202, wire: "000000000000"},
	{
		name: "0x8300 text 2013", id: 0x8300, version: message.V2013,
		wire: "01" + "6869", validPrefixes: []int{1, 2},
	},
	{
		name: "0x8300 text 2019", id: 0x8300, version: message.V2019,
		wire: "01" + "02" + "6869", validPrefixes: []int{2, 3},
	},
	{name: "0x8800 media ack without retransmission tail", id: 0x8800, wire: "00000007"},
	{
		name: "0x8800 media ack with retransmission tail", id: 0x8800,
		wire: "00000007" + "02" + "0001" + "0002", validPrefixes: []int{4},
	},
	{
		name: "0x8800 media ack with empty retransmission tail", id: 0x8800,
		wire: "00000007" + "00", validPrefixes: []int{4},
	},
	{name: "0x8801 camera shoot", id: 0x8801, wire: "01ffff000501030580404080"},
	{name: "0x8801 stop recording", id: 0x8801, wire: "010000000000000000000000"},
	{
		name: "0x8802 stored media query", id: 0x8802,
		wire: "0001ff" + "240101120000" + "241231235959",
	},
	{
		name: "0x8802 unbounded window", id: 0x8802,
		wire: "ff00ff" + "000000000000" + "000000000000",
	},
	{
		name: "0x8803 stored media upload", id: 0x8803,
		wire: "0201ff" + "240101120000" + "241231235959" + "01",
	},
	{
		name: "0x8900 pass-through", id: 0x8900,
		wire: "f0" + "4142", validPrefixes: []int{1, 2},
	},
	{name: "0x8900 empty pass-through", id: 0x8900, wire: "f0"},
}

// dnDecode decodes body into a freshly registered value for id.
func dnDecode(t *testing.T, id uint16, ctx message.Context, body []byte) (message.Body, error) {
	t.Helper()
	b, known := message.Default.New(id, message.Downlink)
	if !known {
		t.Fatalf("message 0x%04X is not registered", id)
	}
	if got := b.Direction(); got != message.Downlink {
		t.Fatalf("0x%04X: direction = %v, want Downlink", id, got)
	}
	if got := b.MsgID(); got != id {
		t.Fatalf("MsgID = 0x%04X, want 0x%04X", got, id)
	}
	dec, ok := b.(message.Decodable)
	if !ok {
		t.Fatalf("0x%04X does not implement message.Decodable", id)
	}
	r := codec.NewReader(body, nil)
	dec.DecodeBody(r, ctx)
	return b, r.Err()
}

// dnEncode re-encodes a decoded body.
func dnEncode(t *testing.T, b message.Body, ctx message.Context) []byte {
	t.Helper()
	enc, ok := b.(message.Encodable)
	if !ok {
		t.Fatalf("0x%04X does not implement message.Encodable", b.MsgID())
	}
	w := codec.NewWriter(nil, nil)
	enc.EncodeBody(w, ctx)
	if err := w.Err(); err != nil {
		t.Fatalf("0x%04X: encode: %v", b.MsgID(), err)
	}
	return w.Bytes()
}

// TestDownlinkRoundTrip is the property that keeps encode and decode inverses
// of one another: a body decoded from the wire must re-encode to the same
// bytes, including optional tails and edition-dependent fields.
func TestDownlinkRoundTrip(t *testing.T) {
	t.Parallel()
	for _, c := range dnCases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ctx := dnTestCtx(c.version)
			want := dnHex(t, c.wire)
			b, err := dnDecode(t, c.id, ctx, want)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			got := dnEncode(t, b, ctx)
			if !dnBytesEqual(got, want) {
				t.Fatalf("round trip:\n got %x\nwant %x", got, want)
			}
		})
	}
}

// TestDownlinkTruncation cuts every body at every length short of its own and
// requires the reader to report the failure rather than panic or invent a
// field. Lengths listed in validPrefixes are legitimate shorter forms and must
// instead decode cleanly and round-trip.
func TestDownlinkTruncation(t *testing.T) {
	t.Parallel()
	for _, c := range dnCases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ctx := dnTestCtx(c.version)
			full := dnHex(t, c.wire)
			for n := range len(full) {
				prefix := full[:n]
				b, err := dnDecode(t, c.id, ctx, prefix)
				if dnContainsInt(c.validPrefixes, n) {
					if err != nil {
						t.Errorf("prefix of %d bytes: unexpected error: %v", n, err)
						continue
					}
					if got := dnEncode(t, b, ctx); !dnBytesEqual(got, prefix) {
						t.Errorf("prefix of %d bytes: round trip:\n got %x\nwant %x", n, got, prefix)
					}
					continue
				}
				if err == nil {
					t.Errorf("prefix of %d bytes: decoded without error, want truncation error", n)
				}
			}
		})
	}
}

// TestDownlinkInvalidBCD checks that a non-decimal nibble in a timestamp is a
// decode failure and not a plausible-looking wrong date.
func TestDownlinkInvalidBCD(t *testing.T) {
	t.Parallel()
	body := dnHex(t, "0001ff"+"24ab01120000"+"241231235959")
	if _, err := dnDecode(t, 0x8802, dnTestCtx(message.V2019), body); err == nil {
		t.Fatal("decoded invalid BCD without error")
	}
}

// TestDownlinkTrailingBytesIgnored documents that the empty-bodied commands do
// not consume trailing bytes: reporting the deviation is the frame layer's job,
// and swallowing the bytes here would hide it.
func TestDownlinkTrailingBytesIgnored(t *testing.T) {
	t.Parallel()
	for _, id := range []uint16{0x8104, 0x8107, 0x8201} {
		b, err := dnDecode(t, id, dnTestCtx(message.V2019), []byte{0xAA})
		if err != nil {
			t.Fatalf("0x%04X: decode: %v", id, err)
		}
		if got := dnEncode(t, b, dnTestCtx(message.V2019)); len(got) != 0 {
			t.Fatalf("0x%04X: encoded %x, want empty body", id, got)
		}
	}
}

// TestDownlinkDecodedValues spot-checks that the fields land where they belong,
// which a byte-level round trip alone would not catch: a decoder that swapped
// two same-width fields still round-trips.
func TestDownlinkDecodedValues(t *testing.T) {
	t.Parallel()
	ctx := dnTestCtx(message.V2019)

	b, err := dnDecode(t, 0x8001, ctx, dnHex(t, "0001800200"))
	if err != nil {
		t.Fatalf("0x8001: %v", err)
	}
	ack, ok := b.(*PlatformGeneralResponse)
	if !ok {
		t.Fatalf("0x8001 decoded to %T", b)
	}
	if ack.ReplySerialNo != 1 || ack.ReplyMsgID != 0x8002 || ack.Result != GeneralResultOK {
		t.Fatalf("0x8001 = %+v", ack)
	}

	b, err = dnDecode(t, 0x8100, ctx, dnHex(t, "00050041555448"))
	if err != nil {
		t.Fatalf("0x8100: %v", err)
	}
	reg, ok := b.(*RegistrationResponse)
	if !ok {
		t.Fatalf("0x8100 decoded to %T", b)
	}
	if reg.ReplySerialNo != 5 || reg.Result != RegistrationResultOK || reg.AuthCode != "AUTH" {
		t.Fatalf("0x8100 = %+v", reg)
	}

	b, err = dnDecode(t, 0x8103, ctx,
		dnHex(t, "01"+"00000001"+"04"+"0000003c"))
	if err != nil {
		t.Fatalf("0x8103: %v", err)
	}
	set, ok := b.(*SetParameters)
	if !ok {
		t.Fatalf("0x8103 decoded to %T", b)
	}
	if len(set.Items) != 1 || set.Items[0].ID != SetParamIDHeartbeatInterval ||
		!dnBytesEqual(set.Items[0].Value, []byte{0, 0, 0, 60}) {
		t.Fatalf("0x8103 = %+v", set.Items)
	}

	b, err = dnDecode(t, 0x8106, ctx, dnHex(t, "020000000100000013"))
	if err != nil {
		t.Fatalf("0x8106: %v", err)
	}
	q, ok := b.(*QuerySpecifiedParameters)
	if !ok {
		t.Fatalf("0x8106 decoded to %T", b)
	}
	if len(q.ParamIDs) != 2 || q.ParamIDs[0] != 0x0001 || q.ParamIDs[1] != 0x0013 {
		t.Fatalf("0x8106 = %+v", q.ParamIDs)
	}

	b, err = dnDecode(t, 0x8003, ctx, dnHex(t, "12340200010002"))
	if err != nil {
		t.Fatalf("0x8003: %v", err)
	}
	rt, ok := b.(*RetransmissionRequest)
	if !ok {
		t.Fatalf("0x8003 decoded to %T", b)
	}
	if rt.OriginalSerialNo != 0x1234 || len(rt.PacketIndexes) != 2 || rt.PacketIndexes[1] != 2 {
		t.Fatalf("0x8003 = %+v", rt)
	}

	b, err = dnDecode(t, 0x8108, message.Context{Version: message.V2013},
		dnHex(t, "00"+"4142434445"+"03"+"312e30"+"00000004"+"deadbeef"))
	if err != nil {
		t.Fatalf("0x8108: %v", err)
	}
	up, ok := b.(*IssueUpgradePackage)
	if !ok {
		t.Fatalf("0x8108 decoded to %T", b)
	}
	if up.ManufacturerID != "ABCDE" || up.Version != "1.0" || len(up.PackageData) != 4 {
		t.Fatalf("0x8108 = %+v", up)
	}

	b, err = dnDecode(t, 0x8300, ctx, dnHex(t, "01"+"02"+"6869"))
	if err != nil {
		t.Fatalf("0x8300: %v", err)
	}
	txt, ok := b.(*TextMessage)
	if !ok {
		t.Fatalf("0x8300 decoded to %T", b)
	}
	if txt.Flag != TextFlagEmergency || txt.TextType != TextTypeService || txt.Text != "hi" {
		t.Fatalf("0x8300 = %+v", txt)
	}

	b, err = dnDecode(t, 0x8802, ctx, dnHex(t, "0001ff"+"240101120000"+"000000000000"))
	if err != nil {
		t.Fatalf("0x8802: %v", err)
	}
	sm, ok := b.(*StoredMediaQuery)
	if !ok {
		t.Fatalf("0x8802 decoded to %T", b)
	}
	want := time.Date(2024, time.January, 1, 12, 0, 0, 0, dnTestLoc).UTC()
	if !sm.StartTime.Equal(want) {
		t.Fatalf("0x8802 start = %v, want %v", sm.StartTime, want)
	}
	if !sm.EndTime.IsZero() {
		t.Fatalf("0x8802 end = %v, want the zero time for the unbounded form", sm.EndTime)
	}

	b, err = dnDecode(t, 0x8803, ctx, dnHex(t, "0201ff"+"240101120000"+"241231235959"+"01"))
	if err != nil {
		t.Fatalf("0x8803: %v", err)
	}
	su, ok := b.(*StoredMediaUpload)
	if !ok {
		t.Fatalf("0x8803 decoded to %T", b)
	}
	if su.MediaType != StoredMediaTypeVideo || su.DeleteFlag != 1 {
		t.Fatalf("0x8803 = %+v", su)
	}

	b, err = dnDecode(t, 0x8900, ctx, dnHex(t, "f04142"))
	if err != nil {
		t.Fatalf("0x8900: %v", err)
	}
	pt, ok := b.(*DataDownlinkPassThrough)
	if !ok {
		t.Fatalf("0x8900 decoded to %T", b)
	}
	if pt.Type != 0xF0 || !dnBytesEqual(pt.Content, []byte("AB")) {
		t.Fatalf("0x8900 = %+v", pt)
	}

	b, err = dnDecode(t, 0x8801, ctx, dnHex(t, "01ffff000501030580404080"))
	if err != nil {
		t.Fatalf("0x8801: %v", err)
	}
	cam, ok := b.(*CameraShootCommand)
	if !ok {
		t.Fatalf("0x8801 decoded to %T", b)
	}
	if cam.ChannelID != 1 || cam.Command != CameraCommandRecord || cam.IntervalSec != 5 ||
		cam.Chroma != 0x80 {
		t.Fatalf("0x8801 = %+v", cam)
	}

	b, err = dnDecode(t, 0x8202, ctx, dnHex(t, "001e0000003c"))
	if err != nil {
		t.Fatalf("0x8202: %v", err)
	}
	tr, ok := b.(*TemporaryTracking)
	if !ok {
		t.Fatalf("0x8202 decoded to %T", b)
	}
	if tr.IntervalSec != 30 || tr.ValidForSec != 60 {
		t.Fatalf("0x8202 = %+v", tr)
	}
}

// TestMediaUploadResponseTailForm pins the distinction the wire makes between
// an absent retransmission tail and a present but empty one.
func TestDownlinkMediaUploadResponseTailForm(t *testing.T) {
	t.Parallel()
	ctx := dnTestCtx(message.V2019)

	b, err := dnDecode(t, 0x8800, ctx, dnHex(t, "00000007"))
	if err != nil {
		t.Fatalf("short form: %v", err)
	}
	short, ok := b.(*MediaUploadResponse)
	if !ok {
		t.Fatalf("decoded to %T", b)
	}
	if short.RequestRetransmit || short.PacketIndexes != nil {
		t.Fatalf("short form = %+v, want no tail", short)
	}

	b, err = dnDecode(t, 0x8800, ctx, dnHex(t, "0000000700"))
	if err != nil {
		t.Fatalf("empty tail: %v", err)
	}
	empty, ok := b.(*MediaUploadResponse)
	if !ok {
		t.Fatalf("decoded to %T", b)
	}
	if !empty.RequestRetransmit || len(empty.PacketIndexes) != 0 {
		t.Fatalf("empty tail = %+v, want a present but empty tail", empty)
	}

	// The two forms must not collapse into one another on the way out.
	if got := dnEncode(t, short, ctx); len(got) != 4 {
		t.Fatalf("short form encoded %x, want four bytes", got)
	}
	if got := dnEncode(t, empty, ctx); len(got) != 5 {
		t.Fatalf("empty tail encoded %x, want five bytes", got)
	}
}

// TestTerminalCommandDestructive guards the classification the gateway's
// authorisation check depends on.
func TestDownlinkTerminalCommandDestructive(t *testing.T) {
	t.Parallel()
	for cmd, want := range map[TerminalCommand]bool{
		TerminalCommandWirelessUpgrade:  false,
		TerminalCommandConnectServer:    false,
		TerminalCommandShutdown:         true,
		TerminalCommandReset:            true,
		TerminalCommandRestoreFactory:   true,
		TerminalCommandCloseDataComms:   true,
		TerminalCommandCloseAllWireless: true,
		TerminalCommand(99):             false,
	} {
		if got := cmd.Destructive(); got != want {
			t.Errorf("%v.Destructive() = %v, want %v", cmd, got, want)
		}
	}
}

// TestEnumStrings covers the rendering of every named value and of the unknown
// form, which is what a conformance report prints for a vendor deviation.
func TestDownlinkEnumStrings(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		got  string
		want string
	}{
		{GeneralResultOK.String(), "ok"},
		{GeneralResultFail.String(), "fail"},
		{GeneralResultMessageError.String(), "message error"},
		{GeneralResultUnsupported.String(), "unsupported"},
		{GeneralResult(9).String(), "GeneralResult(9)"},
		{RegistrationResultOK.String(), "ok"},
		{RegistrationResultVehicleRegistered.String(), "vehicle already registered"},
		{RegistrationResultNoSuchVehicle.String(), "no such vehicle"},
		{RegistrationResultTerminalRegistered.String(), "terminal already registered"},
		{RegistrationResultNoSuchTerminal.String(), "no such terminal"},
		{RegistrationResult(9).String(), "RegistrationResult(9)"},
		{TerminalCommandWirelessUpgrade.String(), "wireless upgrade"},
		{TerminalCommandConnectServer.String(), "connect to specified server"},
		{TerminalCommandShutdown.String(), "shutdown"},
		{TerminalCommandReset.String(), "reset"},
		{TerminalCommandRestoreFactory.String(), "restore factory settings"},
		{TerminalCommandCloseDataComms.String(), "close data communication"},
		{TerminalCommandCloseAllWireless.String(), "close all wireless communication"},
		{TerminalCommand(99).String(), "TerminalCommand(99)"},
	} {
		if tc.got != tc.want {
			t.Errorf("String() = %q, want %q", tc.got, tc.want)
		}
	}
}

// TestSetParamConstructors checks the typed helpers produce the wire layout
// their identifiers require.
func TestDownlinkSetParamConstructors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		item  SetParamItem
		id    uint32
		value []byte
	}{
		{"heartbeat", SetParamHeartbeatInterval(60), 0x0001, []byte{0, 0, 0, 60}},
		{"main server", SetParamMainServerAddr("gw.example"), 0x0013, []byte("gw.example")},
		{"backup server", SetParamBackupServerAddr("bk.example"), 0x0017, []byte("bk.example")},
		{"tcp port", SetParamServerTCPPort(7000), 0x0018, []byte{0, 0, 0x1B, 0x58}},
		{"sleep interval", SetParamSleepReportInterval(300), 0x0029, []byte{0, 0, 1, 0x2C}},
		{"max speed", SetParamMaxSpeed(90), 0x0055, []byte{0, 0, 0, 90}},
		{"overspeed duration", SetParamOverspeedDuration(10), 0x0056, []byte{0, 0, 0, 10}},
	} {
		if tc.item.ID != tc.id {
			t.Errorf("%s: ID = 0x%04X, want 0x%04X", tc.name, tc.item.ID, tc.id)
		}
		if !dnBytesEqual(tc.item.Value, tc.value) {
			t.Errorf("%s: value = %x, want %x", tc.name, tc.item.Value, tc.value)
		}
	}

	// The constructed items must survive a round trip through the message.
	set := &SetParameters{Items: []SetParamItem{
		SetParamHeartbeatInterval(60),
		SetParamMainServerAddr("gw.example"),
		SetParamOverspeedDuration(10),
	}}
	ctx := dnTestCtx(message.V2019)
	wire := dnEncode(t, set, ctx)
	b, err := dnDecode(t, 0x8103, ctx, wire)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got := dnEncode(t, b, ctx); !dnBytesEqual(got, wire) {
		t.Fatalf("round trip:\n got %x\nwant %x", got, wire)
	}
}

// TestManufacturerIDWidth pins the edition-dependent width, which is the field
// that silently corrupts every later field when it is guessed wrong.
func TestDownlinkManufacturerIDWidth(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		version message.Version
		want    int
	}{
		{message.V2013, 5},
		{message.V2019, 11},
		{message.VersionUnspecified, 5},
		{message.Version(9), 5},
	} {
		if got := dnManufacturerIDLen(tc.version); got != tc.want {
			t.Errorf("dnManufacturerIDLen(%v) = %d, want %d", tc.version, got, tc.want)
		}
	}
}

// TestTimezoneFallback checks the profile-derived zone and its UTC fallback.
func TestDownlinkTimezoneFallback(t *testing.T) {
	t.Parallel()
	if got := dnTimeLoc(message.Context{}); got != time.UTC {
		t.Errorf("no profile: %v, want UTC", got)
	}
	if got := dnTimeLoc(message.Context{Profile: &profile.Compiled{}}); got != time.UTC {
		t.Errorf("profile without zone: %v, want UTC", got)
	}
	if got := dnTimeLoc(dnTestCtx(message.V2019)); got != dnTestLoc {
		t.Errorf("profile zone: %v, want %v", got, dnTestLoc)
	}

	// Without a profile the same bytes must decode eight hours later.
	body := dnHex(t, "0001ff"+"240101120000"+"241231235959")
	b, err := dnDecode(t, 0x8802, message.Context{}, body)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	q, ok := b.(*StoredMediaQuery)
	if !ok {
		t.Fatalf("decoded to %T", b)
	}
	if want := time.Date(2024, time.January, 1, 12, 0, 0, 0, time.UTC); !q.StartTime.Equal(want) {
		t.Fatalf("start = %v, want %v", q.StartTime, want)
	}
}

// TestUpgradeVersionTooLong checks that a version string too long for its
// one-byte length fails the encode instead of shipping a frame whose length
// byte disagrees with its payload.
func TestDownlinkUpgradeVersionTooLong(t *testing.T) {
	t.Parallel()
	m := &IssueUpgradePackage{
		UpgradeType:    0,
		ManufacturerID: "ABCDE",
		Version:        strings.Repeat("9", 300),
	}
	w := codec.NewWriter(nil, nil)
	m.EncodeBody(w, message.Context{Version: message.V2013})
	if w.Err() == nil {
		t.Fatal("encoded a 300 byte version behind a one-byte length")
	}
	// A writer already in error must stay in error and not be patched over.
	dnPatchU8Len(w, "versionLen", 0)
}

// TestEmptyU16List covers the degenerate list helpers.
func TestDownlinkEmptyU16List(t *testing.T) {
	t.Parallel()
	r := codec.NewReader(nil, nil)
	if got := dnDecodeU16List(r, "packetIndex", 0); got != nil {
		t.Errorf("dnDecodeU16List(0) = %v, want nil", got)
	}
	w := codec.NewWriter(nil, nil)
	dnEncodeU16List(w, "count", "packetIndex", nil)
	if got := w.Bytes(); len(got) != 1 || got[0] != 0 {
		t.Errorf("dnEncodeU16List(nil) = %x, want a single zero count byte", got)
	}
}

// TestDownlinkU16ListRefusesAnOverlongCount is the regression test for a
// silently truncated count byte.
//
// The gateway builds these retransmit lists itself, from the set of subpackage
// indexes it is missing, so a list of more than 255 is reachable without any
// device involvement. uint8(len(list)) wrapped: 300 indexes emitted a count
// byte of 44 followed by 512 bytes nothing consumes, and the terminal would
// read that tail as the start of the next message. The encode has to fail.
func TestDownlinkU16ListRefusesAnOverlongCount(t *testing.T) {
	t.Parallel()

	long := make([]uint16, 300)
	for i := range long {
		long[i] = uint16(i + 1)
	}

	tests := []struct {
		name string
		enc  message.Encodable
	}{
		{name: "0x8003_retransmission_request", enc: &RetransmissionRequest{
			OriginalSerialNo: 1, PacketIndexes: long,
		}},
		{name: "0x8800_media_upload_response", enc: &MediaUploadResponse{
			MediaID: 7, RequestRetransmit: true, PacketIndexes: long,
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			w := codec.NewWriter(nil, nil)
			tt.enc.EncodeBody(w, message.Context{Version: message.V2019})
			if w.Err() == nil {
				t.Fatalf("encoded %d indexes behind a one-byte count: % x", len(long), w.Bytes())
			}
		})
	}

	// The boundary still encodes: 255 is representable, so refusing it would
	// break a legitimate repair of a 255-packet upload.
	atLimit := make([]uint16, 255)
	w := codec.NewWriter(nil, nil)
	m := &RetransmissionRequest{OriginalSerialNo: 1, PacketIndexes: atLimit}
	m.EncodeBody(w, message.Context{Version: message.V2019})
	if w.Err() != nil {
		t.Fatalf("255 indexes refused: %v", w.Err())
	}
	if got := w.Bytes(); len(got) != 2+1+2*255 || got[2] != 255 {
		t.Errorf("255 indexes encoded to %d bytes with count %d, want %d bytes with count 255",
			len(got), got[2], 2+1+2*255)
	}
}

// dnBytesEqual compares two byte slices, treating nil and empty as equal because
// an empty tail and an absent one are distinguished by the body's own flag, not
// by slice identity.
func dnBytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// dnContainsInt reports whether v is in list.
func dnContainsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
