package mediatest_test

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-media/internal/mediatest"
	"github.com/dashcams/platform/jt-protocol/jt1078/au"
)

// TestFixturesAreCompleteParameterSets guards the fixtures themselves. A
// muxer test that silently ran against incomplete parameter sets would assert
// nothing about the header a player receives.
func TestFixturesAreCompleteParameterSets(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		params *au.ParamSets
		codec  au.Codec
	}{
		"h264 baseline": {mediatest.H264Params(1280, 720), au.CodecH264},
		"h264 high":     {mediatest.H264HighParams(1920, 1088), au.CodecH264},
		"h264 exotic":   {mediatest.H264ExoticParams(1920, 1080), au.CodecH264},
		"h265 main":     {mediatest.H265Params(1280, 720), au.CodecH265},
		"h265 cropped":  {mediatest.H265CroppedParams(1920, 1080), au.CodecH265},
	} {
		if !tc.params.Complete(tc.codec) {
			t.Errorf("%s: parameter sets are incomplete", name)
		}
		if au.NALType(tc.codec, tc.params.SPS) == 0 {
			t.Errorf("%s: SPS carries no NAL header", name)
		}
	}
}

func TestVideoFrameIsLengthPrefixed(t *testing.T) {
	t.Parallel()
	for _, c := range []au.Codec{au.CodecH264, au.CodecH265, au.CodecUnknown} {
		f := mediatest.VideoFrame(c, 40*time.Millisecond, true, 100)
		if f.Kind != hub.KindVideo || !f.Key || f.PTS != f.DTS {
			t.Fatalf("%s: frame = %+v, want a keyed video frame with PTS == DTS", c, f)
		}
		if len(f.Data) < 4 {
			t.Fatalf("%s: frame data is %d bytes", c, len(f.Data))
		}
		n := binary.BigEndian.Uint32(f.Data[:4])
		if int(n) != len(f.Data)-4 {
			t.Errorf("%s: length prefix = %d, want %d", c, n, len(f.Data)-4)
		}
	}
	// A zero payload still yields a NAL, because a muxer must never receive an
	// empty sample.
	if got := mediatest.VideoFrame(au.CodecH264, 0, false, 0); len(got.Data) <= 4 {
		t.Errorf("zero-payload frame data = %d bytes, want a non-empty NAL", len(got.Data))
	}
}

func TestAudioFrame(t *testing.T) {
	t.Parallel()
	f := mediatest.AudioFrame(20*time.Millisecond, 160)
	if f.Kind != hub.KindAudio || len(f.Data) != 160 {
		t.Fatalf("frame = %+v, want a 160-byte audio frame", f)
	}
}
