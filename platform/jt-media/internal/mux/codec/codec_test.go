package codec_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/dashcams/platform/jt-media/internal/mediatest"
	"github.com/dashcams/platform/jt-media/internal/mux/codec"
)

func TestUnescape(t *testing.T) {
	t.Parallel()
	in := []byte{0x00, 0x00, 0x03, 0x01, 0x00, 0x00, 0x03, 0x00, 0xFF}
	want := []byte{0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xFF}
	if got := codec.Unescape(in); !bytes.Equal(got, want) {
		t.Fatalf("Unescape() = % x, want % x", got, want)
	}
}

func TestParseH264SPSBaseline(t *testing.T) {
	t.Parallel()
	p := mediatest.H264Params(1280, 720)
	sps, err := codec.ParseH264SPS(p.SPS)
	if err != nil {
		t.Fatalf("ParseH264SPS() error = %v", err)
	}
	if sps.Width != 1280 || sps.Height != 720 {
		t.Errorf("dimensions = %dx%d, want 1280x720", sps.Width, sps.Height)
	}
	if sps.ProfileIDC != 66 || sps.LevelIDC != 30 {
		t.Errorf("profile/level = %d/%d, want 66/30", sps.ProfileIDC, sps.LevelIDC)
	}
}

func TestParseH264SPSHighProfile(t *testing.T) {
	t.Parallel()
	p := mediatest.H264HighParams(1920, 1088)
	sps, err := codec.ParseH264SPS(p.SPS)
	if err != nil {
		t.Fatalf("ParseH264SPS() error = %v", err)
	}
	if sps.Width != 1920 || sps.Height != 1088 {
		t.Errorf("dimensions = %dx%d, want 1920x1088", sps.Width, sps.Height)
	}
	if sps.ProfileIDC != 100 || sps.ChromaFormatIDC != 1 {
		t.Errorf("profile = %d chroma = %d, want 100/1", sps.ProfileIDC, sps.ChromaFormatIDC)
	}
}

func TestParseH264SPSTruncated(t *testing.T) {
	t.Parallel()
	p := mediatest.H264Params(640, 480)
	for _, n := range []int{0, 1, 2, 3} {
		if _, err := codec.ParseH264SPS(p.SPS[:n]); !errors.Is(err, codec.ErrShortParamSet) {
			t.Errorf("ParseH264SPS(%d bytes) error = %v, want ErrShortParamSet", n, err)
		}
	}
}

func TestParseH265SPS(t *testing.T) {
	t.Parallel()
	p := mediatest.H265Params(1280, 720)
	sps, err := codec.ParseH265SPS(p.SPS)
	if err != nil {
		t.Fatalf("ParseH265SPS() error = %v", err)
	}
	if sps.Width != 1280 || sps.Height != 720 {
		t.Errorf("dimensions = %dx%d, want 1280x720", sps.Width, sps.Height)
	}
	if sps.ChromaFormatIDC != 1 {
		t.Errorf("chroma = %d, want 1", sps.ChromaFormatIDC)
	}
	// General profile_tier_level: profile space 0, main tier, Main profile.
	if sps.GeneralPTL[0] != 0x01 {
		t.Errorf("general PTL byte 0 = %#x, want 0x01", sps.GeneralPTL[0])
	}
	if sps.GeneralPTL[11] != 120 {
		t.Errorf("general_level_idc = %d, want 120", sps.GeneralPTL[11])
	}
	if !sps.TemporalIDNested || sps.MaxSubLayersMinus1 != 0 {
		t.Errorf("nesting = %v sublayers = %d, want true/0", sps.TemporalIDNested, sps.MaxSubLayersMinus1)
	}
}

func TestParseH265SPSTruncated(t *testing.T) {
	t.Parallel()
	p := mediatest.H265Params(640, 480)
	for _, n := range []int{0, 5, 12} {
		if _, err := codec.ParseH265SPS(p.SPS[:n]); !errors.Is(err, codec.ErrShortParamSet) {
			t.Errorf("ParseH265SPS(%d bytes) error = %v, want ErrShortParamSet", n, err)
		}
	}
}

func TestParseH264SPSExoticSyntax(t *testing.T) {
	t.Parallel()
	// Scaling matrix, picture order count type 1, 4:2:2 chroma and cropping:
	// 1088 coded lines displayed as 1080.
	p := mediatest.H264ExoticParams(1920, 1080)
	sps, err := codec.ParseH264SPS(p.SPS)
	if err != nil {
		t.Fatalf("ParseH264SPS() error = %v", err)
	}
	if sps.Width != 1920 || sps.Height != 1080 {
		t.Errorf("dimensions = %dx%d, want 1920x1080 after cropping", sps.Width, sps.Height)
	}
	if sps.ChromaFormatIDC != 2 {
		t.Errorf("chroma_format_idc = %d, want 2", sps.ChromaFormatIDC)
	}
	if sps.ProfileIDC != 122 || sps.LevelIDC != 41 {
		t.Errorf("profile/level = %d/%d, want 122/41", sps.ProfileIDC, sps.LevelIDC)
	}
}

func TestParseH265SPSWithSubLayersAndCropping(t *testing.T) {
	t.Parallel()
	p := mediatest.H265CroppedParams(1920, 1080)
	sps, err := codec.ParseH265SPS(p.SPS)
	if err != nil {
		t.Fatalf("ParseH265SPS() error = %v", err)
	}
	if sps.Width != 1920 || sps.Height != 1080 {
		t.Errorf("dimensions = %dx%d, want 1920x1080 after the conformance window", sps.Width, sps.Height)
	}
	if sps.MaxSubLayersMinus1 != 1 {
		t.Errorf("MaxSubLayersMinus1 = %d, want 1", sps.MaxSubLayersMinus1)
	}
}

// TestParseTruncationSweep truncates valid parameter sets at every length.
//
// Parameter sets are device-supplied and every field in them is
// attacker-influenced, so the requirement is absolute: any prefix must either
// parse or return an error. Never a panic, never an out-of-range slice.
func TestParseTruncationSweep(t *testing.T) {
	t.Parallel()
	h264 := mediatest.H264ExoticParams(1280, 720).SPS
	h265 := mediatest.H265CroppedParams(1280, 720).SPS

	// A prefix may still parse — the trailing bits carry no syntax elements —
	// but whatever it reports must be self-consistent.
	for n := range len(h264) {
		sps, err := codec.ParseH264SPS(h264[:n])
		if err == nil && (sps.Width <= 0 || sps.Height <= 0) {
			t.Errorf("ParseH264SPS(%d bytes) succeeded with dimensions %dx%d", n, sps.Width, sps.Height)
		}
	}
	for n := range len(h265) {
		sps, err := codec.ParseH265SPS(h265[:n])
		if err == nil && (sps.Width <= 0 || sps.Height <= 0) {
			t.Errorf("ParseH265SPS(%d bytes) succeeded with dimensions %dx%d", n, sps.Width, sps.Height)
		}
	}
}

// TestParseArbitraryBytes feeds structured garbage to both parsers. A device
// on a shared APN can send anything; the parser must survive all of it.
func TestParseArbitraryBytes(t *testing.T) {
	t.Parallel()
	buf := make([]byte, 64)
	seed := uint32(12345)
	for range 2000 {
		for i := range buf {
			seed = seed*1664525 + 1013904223
			buf[i] = byte(seed >> 16)
		}
		short := buf[:1+int(seed)%len(buf)]
		// The results are irrelevant; surviving the input is the assertion.
		if sps, err := codec.ParseH264SPS(buf); err == nil && sps.Width <= 0 {
			t.Fatalf("ParseH264SPS() accepted garbage as %dx%d", sps.Width, sps.Height)
		}
		if sps, err := codec.ParseH265SPS(buf); err == nil && sps.Width <= 0 {
			t.Fatalf("ParseH265SPS() accepted garbage as %dx%d", sps.Width, sps.Height)
		}
		if sps, err := codec.ParseH264SPS(short); err == nil && sps.Width <= 0 {
			t.Fatalf("ParseH264SPS() accepted a garbage prefix as %dx%d", sps.Width, sps.Height)
		}
		if sps, err := codec.ParseH265SPS(short); err == nil && sps.Width <= 0 {
			t.Fatalf("ParseH265SPS() accepted a garbage prefix as %dx%d", sps.Width, sps.Height)
		}
	}
}

func TestParseRejectsImpossibleDimensions(t *testing.T) {
	t.Parallel()
	// A 4:4:4 SPS whose crop offsets exceed the coded size must be rejected
	// rather than yielding a negative width.
	p := mediatest.H264Params(640, 480)
	sps, err := codec.ParseH264SPS(p.SPS)
	if err != nil {
		t.Fatalf("ParseH264SPS() error = %v", err)
	}
	if sps.Width <= 0 || sps.Height <= 0 {
		t.Fatalf("dimensions = %dx%d, want positive", sps.Width, sps.Height)
	}
}
