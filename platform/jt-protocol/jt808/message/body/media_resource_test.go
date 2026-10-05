package body_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-protocol/jt808/codec"
	"github.com/dashcams/platform/jt-protocol/jt808/message"
	"github.com/dashcams/platform/jt-protocol/jt808/message/body"
	"github.com/dashcams/platform/jt-protocol/profile"
)

// resItemLen is the fixed width of one record in a 0x1205 resource list:
// channel, two BCD timestamps, the alarm mask, three selectors and a size.
const resItemLen = 1 + 6 + 6 + 8 + 1 + 1 + 1 + 4

// resQueryLen is the width of a 0x9205 resource query.
const resQueryLen = 1 + 6 + 6 + 8 + 1 + 1 + 1

// resUnbounded is the all-zero BCD timestamp: "from the earliest recording
// held" as a start, "up to the newest" as an end. It is a sentinel, not a date.
var resUnbounded = []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}

// resNagpurBCD is 2026-08-19 14:30:00 local time.
var resNagpurBCD = []byte{0x26, 0x08, 0x19, 0x14, 0x30, 0x00}

// resKolkata is the zone an Indian fleet's devices are configured for, as a
// fixed offset so the test does not depend on the host tzdata.
var resKolkata = time.FixedZone("IST", 5*3600+30*60)

// resDecode runs a decoder over raw and returns the reader's sticky error.
func resDecode(m message.Decodable, ctx message.Context, raw []byte) error {
	r := codec.NewReader(raw, nil)
	m.DecodeBody(r, ctx)
	return r.Err()
}

// resEncode runs an encoder and returns the bytes with the writer's error.
func resEncode(m message.Encodable, ctx message.Context) ([]byte, error) {
	w := codec.NewWriter(nil, nil)
	m.EncodeBody(w, ctx)
	return w.Bytes(), w.Err()
}

// resCtx binds a profile timezone, or none when loc is nil.
func resCtx(loc *time.Location) message.Context {
	if loc == nil {
		return message.Context{}
	}
	return message.Context{Profile: &profile.Compiled{Timezone: loc}}
}

// resBE64 appends a big-endian uint64.
func resBE64(dst []byte, v uint64) []byte {
	for s := 56; s >= 0; s -= 8 {
		dst = append(dst, byte(v>>uint(s)))
	}
	return dst
}

// resQueryBody assembles a 0x9205 recorded-resource query.
func resQueryBody(channel uint8, start, end []byte, alarm uint64,
	mt body.MediaType, sf body.StreamFilter, st body.StorageType,
) []byte {
	out := make([]byte, 0, resQueryLen)
	out = append(out, channel)
	out = append(out, start...)
	out = append(out, end...)
	out = resBE64(out, alarm)
	return append(out, byte(mt), byte(sf), byte(st))
}

// resItemBytes assembles one record of a 0x1205 resource list.
func resItemBytes(channel uint8, start, end []byte, alarm uint64,
	mt body.MediaType, sf body.StreamFilter, st body.StorageType, size uint32,
) []byte {
	out := make([]byte, 0, resItemLen)
	out = append(out, channel)
	out = append(out, start...)
	out = append(out, end...)
	out = resBE64(out, alarm)
	out = append(out, byte(mt), byte(sf), byte(st))
	return append(out, byte(size>>24), byte(size>>16), byte(size>>8), byte(size))
}

// resListBody assembles a 0x1205 resource list with an explicit count, so that
// a count which disagrees with the records present can be constructed.
func resListBody(serial uint16, count uint32, items ...[]byte) []byte {
	out := make([]byte, 0, 6+len(items)*resItemLen)
	out = append(out, byte(serial>>8), byte(serial),
		byte(count>>24), byte(count>>16), byte(count>>8), byte(count))
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}

// resLenPrefixed renders a one-byte length followed by the string's bytes.
func resLenPrefixed(dst []byte, s string) []byte {
	dst = append(dst, byte(len(s)))
	return append(dst, s...)
}

// resUploadBody assembles a 0x9206 file upload command.
func resUploadBody(host string, port uint16, user, pass, path string, channel uint8,
	start, end []byte, alarm uint64,
	mt body.MediaType, sf body.StreamFilter, st body.StorageType, condition uint8,
) []byte {
	out := make([]byte, 0, 4+len(host)+len(user)+len(pass)+len(path)+2+resQueryLen+1)
	out = resLenPrefixed(out, host)
	out = append(out, byte(port>>8), byte(port))
	out = resLenPrefixed(out, user)
	out = resLenPrefixed(out, pass)
	out = resLenPrefixed(out, path)
	out = append(out, channel)
	out = append(out, start...)
	out = append(out, end...)
	out = resBE64(out, alarm)
	return append(out, byte(mt), byte(sf), byte(st), condition)
}

// TestResourceQueryRoundTrip pins the query that tells the platform what
// footage a device is actually holding — the prerequisite for retrieving any of
// it. The alarm mask stays raw because it addresses the same vendor-mapped
// alarm space as a location report.
func TestResourceQueryRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		loc  *time.Location
		raw  []byte
	}{
		{
			name: "bounded_no_alarm_filter",
			loc:  resKolkata,
			raw: resQueryBody(1, resNagpurBCD, resNagpurBCD, 0,
				body.MediaTypeAudioVideo, body.StreamFilterAll, body.StorageTypeAll),
		},
		{
			name: "unbounded_both_ends",
			loc:  resKolkata,
			raw: resQueryBody(0, resUnbounded, resUnbounded, 0,
				body.MediaTypeAudioOrVideo, body.StreamFilterAll, body.StorageTypeAll),
		},
		{
			name: "alarm_filtered_backup_storage",
			loc:  nil,
			raw: resQueryBody(5, resNagpurBCD, resUnbounded, 0x8000_0000_0000_0001,
				body.MediaTypeVideo, body.StreamFilterMain, body.StorageTypeBackup),
		},
		{
			name: "all_ones_selectors",
			loc:  resKolkata,
			raw: resQueryBody(0xFF, resNagpurBCD, resNagpurBCD, 0xFFFF_FFFF_FFFF_FFFF,
				body.MediaType(0xFF), body.StreamFilter(0xFF), body.StorageType(0xFF)),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := resCtx(tt.loc)
			var m body.MediaResourceQuery
			if err := resDecode(&m, ctx, tt.raw); err != nil {
				t.Fatalf("decode: %v", err)
			}

			got, err := resEncode(&m, ctx)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", got, tt.raw)
			}
		})
	}
}

// TestResourceQueryFields pins the layout across the eight-byte alarm mask,
// which sits between the timestamps and the three single-byte selectors. An
// off-by-one there leaves the body exactly the right length and silently
// filters the query by the wrong alarm.
func TestResourceQueryFields(t *testing.T) {
	t.Parallel()

	raw := resQueryBody(3, resNagpurBCD, resUnbounded, 0x0000_0000_0000_0009,
		body.MediaTypeVideo, body.StreamFilterSub, body.StorageTypeMain)

	var m body.MediaResourceQuery
	if err := resDecode(&m, resCtx(resKolkata), raw); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if m.LogicalChannel != 3 {
		t.Errorf("LogicalChannel = %d, want 3", m.LogicalChannel)
	}
	want := time.Date(2026, 8, 19, 9, 0, 0, 0, time.UTC)
	if !m.StartTime.Equal(want) {
		t.Errorf("StartTime = %v, want %v", m.StartTime, want)
	}
	if !m.EndTime.IsZero() {
		t.Errorf("EndTime = %v, want the zero time for the unbounded sentinel", m.EndTime)
	}
	if m.AlarmFlag != 0x09 {
		t.Errorf("AlarmFlag = 0x%016X, want 0x9", m.AlarmFlag)
	}
	if m.MediaType != body.MediaTypeVideo || m.StreamFilter != body.StreamFilterSub ||
		m.StorageType != body.StorageTypeMain {
		t.Errorf("selectors = %d/%d/%d, want video/sub/main", m.MediaType, m.StreamFilter, m.StorageType)
	}
}

// TestResourceQueryStreamFilterZeroIsNoFilter pins the single most confusing
// point in the 1078 signalling set: in the stored-media bodies the value zero
// means "no stream filter", whereas the identically named byte in a live-view
// request means "main stream". Reusing one type for both would silently turn an
// unfiltered query into a main-stream query and hide every sub-stream clip.
func TestResourceQueryStreamFilterZeroIsNoFilter(t *testing.T) {
	t.Parallel()

	if body.StreamFilterAll != 0 {
		t.Fatalf("StreamFilterAll = %d, want 0", body.StreamFilterAll)
	}
	if body.StreamTypeMain != 0 {
		t.Fatalf("StreamTypeMain = %d, want 0", body.StreamTypeMain)
	}
	if body.StreamFilterMain != 1 || body.StreamFilterSub != 2 {
		t.Errorf("StreamFilter main/sub = %d/%d, want 1/2", body.StreamFilterMain, body.StreamFilterSub)
	}
	// The two enumerations disagree on what 1 means, which is the whole point.
	if uint8(body.StreamTypeSub) == uint8(body.StreamFilterSub) {
		t.Error("StreamType and StreamFilter now agree on the sub-stream value; the distinction has been lost")
	}
}

// TestResourceQueryTruncation walks a cut point across the body. Every field is
// mandatory, so no proper prefix is a valid query.
func TestResourceQueryTruncation(t *testing.T) {
	t.Parallel()

	full := resQueryBody(1, resNagpurBCD, resNagpurBCD, 0x0F,
		body.MediaTypeAudioVideo, body.StreamFilterAll, body.StorageTypeAll)

	for cut := range len(full) {
		var m body.MediaResourceQuery
		if err := resDecode(&m, resCtx(resKolkata), full[:cut]); err == nil {
			t.Errorf("a %d-byte prefix of a %d-byte query decoded without an error", cut, len(full))
		}
	}
}

// TestResourceQueryInvalidBCD pins that a malformed timestamp fails the read.
func TestResourceQueryInvalidBCD(t *testing.T) {
	t.Parallel()

	raw := resQueryBody(1, []byte{0x26, 0x08, 0x19, 0x14, 0x30, 0xAF}, resUnbounded, 0,
		body.MediaTypeAudioVideo, body.StreamFilterAll, body.StorageTypeAll)

	var m body.MediaResourceQuery
	err := resDecode(&m, resCtx(resKolkata), raw)
	if err == nil {
		t.Fatal("a non-decimal nibble in the start time decoded without an error")
	}
	if !errors.Is(err, codec.ErrInvalidBCD) {
		t.Errorf("error = %v, want it to wrap ErrInvalidBCD", err)
	}
}

// TestResourceListRoundTrip pins the reply a device uploads: the index of what
// it is holding, with a reported size per item. That size is the number a
// retrieval has to be planned against, because pulling the clip over 4G is
// metered.
func TestResourceListRoundTrip(t *testing.T) {
	t.Parallel()

	item := func(ch uint8, size uint32) []byte {
		return resItemBytes(ch, resNagpurBCD, resNagpurBCD, 0x01,
			body.MediaTypeAudioVideo, body.StreamFilterMain, body.StorageTypeMain, size)
	}

	tests := []struct {
		name string
		loc  *time.Location
		raw  []byte
	}{
		{name: "empty_list", loc: resKolkata, raw: resListBody(0x1234, 0)},
		{name: "single_item", loc: resKolkata, raw: resListBody(1, 1, item(1, 4_194_304))},
		{
			name: "several_items",
			loc:  resKolkata,
			raw:  resListBody(2, 3, item(1, 1024), item(2, 0), item(33, 0xFFFF_FFFF)),
		},
		{
			name: "unbounded_timestamps",
			loc:  nil,
			raw: resListBody(3, 1, resItemBytes(1, resUnbounded, resUnbounded, 0,
				body.MediaTypeAudio, body.StreamFilterAll, body.StorageTypeAll, 512)),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := resCtx(tt.loc)
			var m body.MediaResourceList
			if err := resDecode(&m, ctx, tt.raw); err != nil {
				t.Fatalf("decode: %v", err)
			}

			got, err := resEncode(&m, ctx)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", got, tt.raw)
			}
		})
	}
}

// TestResourceListItemFields pins one record's layout end to end, so a shifted
// field would show up here rather than as a clip whose reported size is
// actually somebody's alarm mask.
func TestResourceListItemFields(t *testing.T) {
	t.Parallel()

	raw := resListBody(7, 1, resItemBytes(33, resNagpurBCD, resUnbounded, 0x0000_0000_0000_0100,
		body.MediaTypeVideo, body.StreamFilterSub, body.StorageTypeBackup, 4_194_304))

	var m body.MediaResourceList
	if err := resDecode(&m, resCtx(resKolkata), raw); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if m.ReplySerialNo != 7 {
		t.Errorf("ReplySerialNo = %d, want 7", m.ReplySerialNo)
	}
	if len(m.Items) != 1 {
		t.Fatalf("decoded %d items, want 1", len(m.Items))
	}

	it := m.Items[0]
	if it.LogicalChannel != 33 {
		t.Errorf("LogicalChannel = %d, want 33", it.LogicalChannel)
	}
	want := time.Date(2026, 8, 19, 9, 0, 0, 0, time.UTC)
	if !it.StartTime.Equal(want) {
		t.Errorf("StartTime = %v, want %v", it.StartTime, want)
	}
	if !it.EndTime.IsZero() {
		t.Errorf("EndTime = %v, want the zero time for the unbounded sentinel", it.EndTime)
	}
	if it.AlarmFlag != 0x0100 {
		t.Errorf("AlarmFlag = 0x%016X, want 0x100", it.AlarmFlag)
	}
	if it.SizeBytes != 4_194_304 {
		t.Errorf("SizeBytes = %d, want 4194304", it.SizeBytes)
	}
}

// TestResourceListLyingCount is the allocation-attack test. The item count is a
// 32-bit field, so any device on the shared APN can announce four billion
// records in a six-byte frame. The decoder must bound its preallocation by what
// the body could actually hold and then fail on the first missing record —
// never allocate from the declared count, never spin, never panic.
func TestResourceListLyingCount(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "four_billion_records_no_body", raw: resListBody(1, 0xFFFF_FFFF)},
		{name: "one_million_records_no_body", raw: resListBody(1, 1<<20)},
		{
			name: "count_exceeds_records_present",
			raw: resListBody(1, 4, resItemBytes(1, resNagpurBCD, resNagpurBCD, 0,
				body.MediaTypeAudioVideo, body.StreamFilterAll, body.StorageTypeAll, 1)),
		},
		{name: "truncated_mid_record", raw: append(resListBody(1, 1), 0x01, 0x26, 0x08)},
		{name: "truncated_before_count", raw: []byte{0x00, 0x01, 0x00, 0x00}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			done := make(chan error, 1)
			go func() {
				var m body.MediaResourceList
				done <- resDecode(&m, resCtx(resKolkata), tt.raw)
			}()

			select {
			case err := <-done:
				if err == nil {
					t.Error("a list declaring more records than it holds decoded without an error")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the decoder did not return; a declared count is being trusted as a loop bound")
			}
		})
	}
}

// TestResourceListTruncation walks a cut point across the body. The count is
// baked into bytes three to six, so every proper prefix must fail.
func TestResourceListTruncation(t *testing.T) {
	t.Parallel()

	full := resListBody(7, 2,
		resItemBytes(1, resNagpurBCD, resNagpurBCD, 1,
			body.MediaTypeAudioVideo, body.StreamFilterAll, body.StorageTypeAll, 1024),
		resItemBytes(2, resUnbounded, resNagpurBCD, 0,
			body.MediaTypeVideo, body.StreamFilterSub, body.StorageTypeBackup, 2048),
	)

	for cut := range len(full) {
		var m body.MediaResourceList
		if err := resDecode(&m, resCtx(resKolkata), full[:cut]); err == nil {
			t.Errorf("a %d-byte prefix of a %d-byte list decoded without an error", cut, len(full))
		}
	}
}

// TestResourceListUnencodableTimestamp covers the writer's BCD guard on a
// record's timestamps.
func TestResourceListUnencodableTimestamp(t *testing.T) {
	t.Parallel()

	m := body.MediaResourceList{
		ReplySerialNo: 1,
		Items: []body.ResourceItem{{
			LogicalChannel: 1,
			// A year before the common era renders with a sign, which is not a
			// BCD digit.
			StartTime: time.Date(-1, time.January, 1, 0, 0, 0, 0, time.UTC),
		}},
	}

	if _, err := resEncode(&m, resCtx(resKolkata)); err == nil {
		t.Error("a timestamp the BCD field cannot express produced a body instead of failing the writer")
	}
}

// TestFileUploadRoundTrip pins the command that pushes footage to an FTP
// server the platform names. Note what travels in this body: a username and
// password in the clear, over a protocol with no transport security. The
// private APN is doing the real security work, and anyone who can observe this
// frame can read the fleet's archive.
func TestFileUploadRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		loc  *time.Location
		raw  []byte
	}{
		{
			name: "typical",
			loc:  resKolkata,
			raw: resUploadBody("ftp.fleet.example.in", 21, "dashcam", "s3cr3t", "/evidence/2026-08-19",
				1, resNagpurBCD, resNagpurBCD, 0x01,
				body.MediaTypeAudioVideo, body.StreamFilterMain, body.StorageTypeMain, 0),
		},
		{
			name: "all_strings_empty",
			loc:  nil,
			raw: resUploadBody("", 0, "", "", "", 0, resUnbounded, resUnbounded, 0,
				body.MediaTypeAudioOrVideo, body.StreamFilterAll, body.StorageTypeAll, 0),
		},
		{
			name: "max_width_strings",
			loc:  resKolkata,
			raw: resUploadBody(strings.Repeat("h", 0xFF), 0xFFFF,
				strings.Repeat("u", 0xFF), strings.Repeat("p", 0xFF), strings.Repeat("/", 0xFF),
				0xFF, resNagpurBCD, resUnbounded, 0xFFFF_FFFF_FFFF_FFFF,
				body.MediaType(0xFF), body.StreamFilter(0xFF), body.StorageType(0xFF), 0xFF),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := resCtx(tt.loc)
			var m body.MediaFileUpload
			if err := resDecode(&m, ctx, tt.raw); err != nil {
				t.Fatalf("decode: %v", err)
			}

			got, err := resEncode(&m, ctx)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", got, tt.raw)
			}
		})
	}
}

// TestFileUploadFields pins that the four variable-length strings are read in
// the order host, user, password, path — with the port wedged between the first
// two. Swapping the user and password fields would leak the password into a log
// line that legitimately records the username.
func TestFileUploadFields(t *testing.T) {
	t.Parallel()

	raw := resUploadBody("ftp.example.in", 2121, "dashcam", "s3cr3t", "/evidence",
		4, resNagpurBCD, resUnbounded, 0x02,
		body.MediaTypeVideo, body.StreamFilterSub, body.StorageTypeBackup, 1)

	var m body.MediaFileUpload
	if err := resDecode(&m, resCtx(resKolkata), raw); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if m.FTPHost != "ftp.example.in" {
		t.Errorf("FTPHost = %q, want ftp.example.in", m.FTPHost)
	}
	if m.Port != 2121 {
		t.Errorf("Port = %d, want 2121", m.Port)
	}
	if m.Username != "dashcam" {
		t.Errorf("Username = %q, want dashcam", m.Username)
	}
	if m.Password != "s3cr3t" {
		t.Errorf("Password = %q, want s3cr3t", m.Password)
	}
	if m.Path != "/evidence" {
		t.Errorf("Path = %q, want /evidence", m.Path)
	}
	if m.LogicalChannel != 4 || m.AlarmFlag != 0x02 || m.Condition != 1 {
		t.Errorf("trailing fields = %d/0x%X/%d, want 4/0x2/1", m.LogicalChannel, m.AlarmFlag, m.Condition)
	}
}

// TestFileUploadLyingLengthPrefix is the headline hostile-input test for this
// file. Four consecutive one-byte length prefixes, each fully device- or
// operator-controlled, are exactly how a malformed 0x9206 from cheap firmware
// would take down a fleet's gateway. Every one of them must produce a recorded
// decode error rather than a panic or a string assembled from adjacent frame
// memory.
func TestFileUploadLyingLengthPrefix(t *testing.T) {
	t.Parallel()

	// Each case declares a length longer than the bytes that follow, at a
	// different one of the four fields.
	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "host_length_lies", raw: []byte{0xFF, 'f', 't', 'p'}},
		{
			name: "username_length_lies",
			raw:  append(resLenPrefixed(nil, "ftp.example.in"), 0x00, 0x15, 0xFF, 'u'),
		},
		{
			name: "password_length_lies",
			raw: append(append(resLenPrefixed(nil, "ftp.example.in"), 0x00, 0x15),
				append(resLenPrefixed(nil, "dashcam"), 0xFF, 'p')...),
		},
		{
			name: "path_length_lies",
			raw: append(append(resLenPrefixed(nil, "ftp.example.in"), 0x00, 0x15),
				append(append(resLenPrefixed(nil, "dashcam"), resLenPrefixed(nil, "s3cr3t")...),
					0xFF, '/')...),
		},
		{name: "length_byte_only", raw: []byte{0x08}},
		{name: "empty_body", raw: nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var m body.MediaFileUpload
			if err := resDecode(&m, resCtx(resKolkata), tt.raw); err == nil {
				t.Error("a field longer than the remaining body decoded without an error")
			}
		})
	}
}

// TestFileUploadStringTooLongToEncode covers the writer's guard on each of the
// four length-prefixed fields. A value wider than a one-byte length must fail
// the writer, not be emitted truncated: a shortened path silently rewrites
// where a fleet's evidence lands.
func TestFileUploadStringTooLongToEncode(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("x", 0x100)

	tests := []struct {
		name string
		m    body.MediaFileUpload
	}{
		{name: "host", m: body.MediaFileUpload{FTPHost: long}},
		{name: "username", m: body.MediaFileUpload{Username: long}},
		{name: "password", m: body.MediaFileUpload{Password: long}},
		{name: "path", m: body.MediaFileUpload{Path: long}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := resEncode(&tt.m, resCtx(resKolkata)); err == nil {
				t.Errorf("a 256-byte %s was written behind a one-byte length field", tt.name)
			}
		})
	}
}

// TestFileUploadTruncation walks a cut point across the body. Every field is
// mandatory, so no proper prefix is a valid command.
func TestFileUploadTruncation(t *testing.T) {
	t.Parallel()

	full := resUploadBody("ftp.example.in", 21, "dashcam", "s3cr3t", "/evidence",
		1, resNagpurBCD, resNagpurBCD, 0x01,
		body.MediaTypeAudioVideo, body.StreamFilterMain, body.StorageTypeMain, 0)

	for cut := range len(full) {
		var m body.MediaFileUpload
		if err := resDecode(&m, resCtx(resKolkata), full[:cut]); err == nil {
			t.Errorf("a %d-byte prefix of a %d-byte upload command decoded without an error", cut, len(full))
		}
	}
}

// TestFileUploadUnencodableTimestamp covers the writer's BCD guard on the two
// timestamps in this body.
func TestFileUploadUnencodableTimestamp(t *testing.T) {
	t.Parallel()

	m := body.MediaFileUpload{
		FTPHost:   "ftp.example.in",
		StartTime: time.Date(-1, time.January, 1, 0, 0, 0, 0, time.UTC),
	}

	if _, err := resEncode(&m, resCtx(resKolkata)); err == nil {
		t.Error("a timestamp the BCD field cannot express produced a body instead of failing the writer")
	}
}

// TestFileUploadCompleteRoundTrip pins the three-byte completion notice. The
// serial number is the only link back to the command that caused the transfer,
// so losing it means an upload that finished cannot be matched to the request
// that asked for it.
func TestFileUploadCompleteRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "success", raw: []byte{0x12, 0x34, 0x00}},
		{name: "failure", raw: []byte{0x00, 0x01, 0x01}},
		{name: "vendor_result", raw: []byte{0xFF, 0xFF, 0xFF}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var m body.MediaFileUploadComplete
			if err := resDecode(&m, message.Context{}, tt.raw); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if m.ReplySerialNo != uint16(tt.raw[0])<<8|uint16(tt.raw[1]) {
				t.Errorf("ReplySerialNo = 0x%04X, want 0x%02X%02X", m.ReplySerialNo, tt.raw[0], tt.raw[1])
			}
			if m.Result != tt.raw[2] {
				t.Errorf("Result = %d, want %d", m.Result, tt.raw[2])
			}

			got, err := resEncode(&m, message.Context{})
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", got, tt.raw)
			}
		})
	}
}

// TestFileUploadControlRoundTrip pins the three-byte transfer control. Pausing
// matters operationally: an upload competes with live telemetry for a metered
// link, so a fleet retrieving evidence in bulk needs to back off without losing
// the transfer.
func TestFileUploadControlRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  []byte
	}{
		{name: "pause", raw: []byte{0x12, 0x34, byte(body.UploadControlPause)}},
		{name: "resume", raw: []byte{0x12, 0x34, byte(body.UploadControlResume)}},
		{name: "cancel", raw: []byte{0x12, 0x34, byte(body.UploadControlCancel)}},
		{name: "undefined_control", raw: []byte{0x00, 0x01, 0x7F}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var m body.MediaFileUploadControl
			if err := resDecode(&m, message.Context{}, tt.raw); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if uint8(m.Control) != tt.raw[2] {
				t.Errorf("Control = %d, want %d", m.Control, tt.raw[2])
			}

			got, err := resEncode(&m, message.Context{})
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, tt.raw) {
				t.Errorf("round trip\n got % X\nwant % X", got, tt.raw)
			}
		})
	}
}

// TestUploadCompleteAndControlTruncation pins that both three-byte bodies fail
// on any short frame rather than defaulting to "success" or "pause".
func TestUploadCompleteAndControlTruncation(t *testing.T) {
	t.Parallel()

	full := []byte{0x12, 0x34, 0x01}

	for cut := range len(full) {
		var complete body.MediaFileUploadComplete
		if err := resDecode(&complete, message.Context{}, full[:cut]); err == nil {
			t.Errorf("a %d-byte completion notice decoded without an error", cut)
		}

		var control body.MediaFileUploadControl
		if err := resDecode(&control, message.Context{}, full[:cut]); err == nil {
			t.Errorf("a %d-byte upload control decoded without an error", cut)
		}
	}
}

// FuzzDecodeMediaResource asserts that arbitrary bytes never panic these
// decoders, with and without a profile zone. This file holds the two constructs
// most likely to break a gateway: a 32-bit device-supplied repeat count and
// four consecutive length-prefixed strings.
func FuzzDecodeMediaResource(f *testing.F) {
	f.Add(resQueryBody(1, resNagpurBCD, resNagpurBCD, 0,
		body.MediaTypeAudioVideo, body.StreamFilterAll, body.StorageTypeAll))
	f.Add(resListBody(1, 1, resItemBytes(1, resNagpurBCD, resNagpurBCD, 0,
		body.MediaTypeAudioVideo, body.StreamFilterAll, body.StorageTypeAll, 1024)))
	f.Add(resListBody(1, 0xFFFF_FFFF))
	f.Add(resUploadBody("ftp.example.in", 21, "u", "p", "/x", 1,
		resNagpurBCD, resUnbounded, 0,
		body.MediaTypeAudioVideo, body.StreamFilterAll, body.StorageTypeAll, 0))
	f.Add([]byte{0xFF, 'a'})
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xFF}, 96))

	contexts := []message.Context{resCtx(nil), resCtx(resKolkata)}

	f.Fuzz(func(t *testing.T, b []byte) {
		for _, ctx := range contexts {
			var query body.MediaResourceQuery
			fuzzRoundTrip(t, "0x9205 resource query", &query, ctx, b)

			var list body.MediaResourceList
			fuzzRoundTrip(t, "0x1205 resource list", &list, ctx, b)

			var upload body.MediaFileUpload
			fuzzRoundTrip(t, "0x9206 upload command", &upload, ctx, b)

			var complete body.MediaFileUploadComplete
			fuzzRoundTrip(t, "0x1206 upload complete", &complete, ctx, b)

			var control body.MediaFileUploadControl
			fuzzRoundTrip(t, "0x9207 upload control", &control, ctx, b)
		}
	})
}

// TestResourceMessagesRegistered asserts that all five resource and file
// transfer bodies are reachable through the registry and report the direction
// their type declares.
//
// Two of them, 0x1205 and 0x1206, are device-to-platform despite identifiers
// below 0x8000, which is where JT/T 1078 breaks the JT/T 808 numbering
// convention. Inferring direction from the identifier would route a device's
// resource list as if the platform had sent it.
func TestResourceMessagesRegistered(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		id   uint16
		dir  message.Direction
	}{
		{name: "resource_query", id: body.MsgResourceQuery, dir: message.Downlink},
		{name: "resource_list_is_uplink_despite_low_id", id: body.MsgResourceList, dir: message.Uplink},
		{name: "file_upload_command", id: body.MsgFileUploadCommand, dir: message.Downlink},
		{name: "file_upload_complete_is_uplink", id: body.MsgFileUploadComplete, dir: message.Uplink},
		{name: "file_upload_control", id: body.MsgFileUploadControl, dir: message.Downlink},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b, ok := message.Default.New(tt.id, tt.dir)
			if !ok {
				t.Fatalf("message 0x%04X is not registered", tt.id)
			}
			if got := b.MsgID(); got != tt.id {
				t.Errorf("MsgID = 0x%04X, want 0x%04X", got, tt.id)
			}
			if got := b.Direction(); got != tt.dir {
				t.Errorf("Direction = %v, want %v", got, tt.dir)
			}
			if _, isDecodable := b.(message.Decodable); !isDecodable {
				t.Errorf("body for 0x%04X does not implement Decodable", tt.id)
			}
			if _, isEncodable := b.(message.Encodable); !isEncodable {
				t.Errorf("body for 0x%04X does not implement Encodable", tt.id)
			}
		})
	}
}
