// Package codec reads the handful of sequence-parameter-set fields a
// container header cannot be written without.
//
// A muxer is mostly plumbing, but three values in every container header come
// from inside the compressed bitstream and nowhere else: the coded picture
// size, the profile/tier/level triple, and the chroma and bit-depth flags.
// FLV's AVCDecoderConfigurationRecord and fMP4's avc1/hvc1 sample entries all
// need them, and a header written with guessed values gives a player that
// either refuses the stream or renders it at the wrong size.
//
// Two details are easy to get wrong and are handled explicitly here:
//
//   - Emulation-prevention bytes. A parameter set on the wire may contain
//     00 00 03 sequences inserted to keep it from looking like a start code.
//     Syntax elements must be read from the unescaped form; the muxers must
//     write the escaped form. Both are available, and they are not mixed up.
//   - Cropping. The coded picture is a whole number of macroblocks or CTUs;
//     1080p is coded as 1088 lines and cropped down. Reporting the coded size
//     puts eight black lines at the bottom of every player.
//
// This package is pure: no I/O, no clock, no logging. Malformed input returns
// an error; it never panics, because a parameter set is device-supplied data
// and every field in it is attacker-influenced.
package codec

import (
	"errors"
	"fmt"
	"math"
)

// Errors reported when a parameter set cannot be read.
var (
	// ErrShortParamSet indicates the parameter set ended before a required
	// field could be read.
	ErrShortParamSet = errors.New("codec: parameter set truncated")
	// ErrUnsupportedParamSet indicates a syntactically valid parameter set
	// this package cannot interpret, such as an unknown chroma format.
	ErrUnsupportedParamSet = errors.New("codec: unsupported parameter set")
)

// H264SPS is the subset of an H.264 sequence parameter set a container needs.
type H264SPS struct {
	// ProfileIDC, ConstraintFlags and LevelIDC are copied verbatim into the
	// AVCDecoderConfigurationRecord.
	ProfileIDC      uint8
	ConstraintFlags uint8
	LevelIDC        uint8
	// ChromaFormatIDC is 1 for the 4:2:0 every dashcam encoder produces.
	ChromaFormatIDC uint8
	// BitDepthLumaMinus8 and BitDepthChromaMinus8 are zero for 8-bit video.
	BitDepthLumaMinus8   uint8
	BitDepthChromaMinus8 uint8
	// Width and Height are the display dimensions after cropping.
	Width  int
	Height int
}

// H265SPS is the subset of an H.265 sequence parameter set a container needs.
type H265SPS struct {
	// GeneralPTL is the twelve-byte general profile_tier_level block, copied
	// verbatim into the HEVCDecoderConfigurationRecord: profile space, tier
	// and profile_idc, the 32 compatibility flags, the 48 constraint flags,
	// and level_idc.
	GeneralPTL [12]byte
	// ChromaFormatIDC is 1 for 4:2:0.
	ChromaFormatIDC uint8
	// BitDepthLumaMinus8 and BitDepthChromaMinus8 are zero for 8-bit video.
	BitDepthLumaMinus8   uint8
	BitDepthChromaMinus8 uint8
	// MaxSubLayersMinus1 feeds the record's numTemporalLayers.
	MaxSubLayersMinus1 uint8
	// TemporalIDNested feeds the record's temporalIdNested flag.
	TemporalIDNested bool
	// Width and Height are the display dimensions after the conformance
	// window is applied.
	Width  int
	Height int
}

// Unescape removes emulation-prevention bytes, turning 00 00 03 xx back into
// 00 00 xx. Syntax elements must be read from the result; containers carry the
// escaped original.
func Unescape(b []byte) []byte {
	out := make([]byte, 0, len(b))
	zeros := 0
	for _, c := range b {
		if zeros >= 2 && c == 0x03 {
			zeros = 0
			continue
		}
		if c == 0x00 {
			zeros++
		} else {
			zeros = 0
		}
		out = append(out, c)
	}
	return out
}

// h264HighProfiles are the profiles whose SPS carries the chroma and bit-depth
// syntax elements.
func h264HasChromaSyntax(profile uint8) bool {
	switch profile {
	case 100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135:
		return true
	default:
		return false
	}
}

// subSampling returns the chroma sub-sampling factors for a chroma_format_idc.
func subSampling(chroma uint8) (subW, subH int, ok bool) {
	switch chroma {
	case 0: // monochrome
		return 1, 1, true
	case 1: // 4:2:0
		return 2, 2, true
	case 2: // 4:2:2
		return 2, 1, true
	case 3: // 4:4:4
		return 1, 1, true
	default:
		return 0, 0, false
	}
}

// ParseH264SPS reads an H.264 SPS NAL unit, with or without its NAL header.
//
// The NAL header byte is detected rather than assumed, because callers hand
// over parameter sets that came from an Annex-B split (header present) and
// from container records alike.
func ParseH264SPS(nal []byte) (H264SPS, error) {
	var s H264SPS
	b := Unescape(nal)
	if len(b) > 0 && b[0]&0x1F == 7 {
		b = b[1:] // strip the NAL header
	}
	if len(b) < 4 {
		return s, fmt.Errorf("codec: h264 sps: %w", ErrShortParamSet)
	}

	s.ProfileIDC = b[0]
	s.ConstraintFlags = b[1]
	s.LevelIDC = b[2]
	s.ChromaFormatIDC = 1

	r := &bitReader{b: b[3:]}
	if _, err := r.ue("h264 seq_parameter_set_id"); err != nil {
		return s, err
	}

	separateColourPlane := false
	if h264HasChromaSyntax(s.ProfileIDC) {
		chroma, err := r.ue("h264 chroma_format_idc")
		if err != nil {
			return s, err
		}
		if chroma > 3 {
			return s, fmt.Errorf("codec: h264 chroma_format_idc %d: %w", chroma, ErrUnsupportedParamSet)
		}
		s.ChromaFormatIDC = uint8(chroma)
		if chroma == 3 {
			flag, ferr := r.bit("h264 separate_colour_plane_flag")
			if ferr != nil {
				return s, ferr
			}
			separateColourPlane = flag == 1
		}
		luma, err := r.ue("h264 bit_depth_luma_minus8")
		if err != nil {
			return s, err
		}
		chromaDepth, err := r.ue("h264 bit_depth_chroma_minus8")
		if err != nil {
			return s, err
		}
		// The bit depths are constrained to 0..6 by the specification, and they
		// are copied straight into an avcC/hvcC record. A parameter set that
		// reports something else is corrupt: truncating it to a byte would
		// write a plausible-looking depth into a decoder configuration and
		// produce a stream that decodes to noise, so it is refused instead.
		if s.BitDepthLumaMinus8, err = smallField("h264 bit_depth_luma_minus8", luma, maxBitDepthMinus8); err != nil {
			return s, err
		}
		if s.BitDepthChromaMinus8, err = smallField("h264 bit_depth_chroma_minus8", chromaDepth, maxBitDepthMinus8); err != nil {
			return s, err
		}
		if _, qerr := r.bit("h264 qpprime_y_zero_transform_bypass_flag"); qerr != nil {
			return s, qerr
		}
		scaling, err := r.bit("h264 seq_scaling_matrix_present_flag")
		if err != nil {
			return s, err
		}
		if scaling == 1 {
			lists := 8
			if chroma == 3 {
				lists = 12
			}
			if err := skipH264ScalingLists(r, lists); err != nil {
				return s, err
			}
		}
	}

	if _, err := r.ue("h264 log2_max_frame_num_minus4"); err != nil {
		return s, err
	}
	pocType, err := r.ue("h264 pic_order_cnt_type")
	if err != nil {
		return s, err
	}
	if perr := skipH264PicOrderCnt(r, pocType); perr != nil {
		return s, perr
	}

	if _, rerr := r.ue("h264 max_num_ref_frames"); rerr != nil {
		return s, rerr
	}
	if _, gerr := r.bit("h264 gaps_in_frame_num_value_allowed_flag"); gerr != nil {
		return s, gerr
	}
	widthMBs, err := r.ue("h264 pic_width_in_mbs_minus1")
	if err != nil {
		return s, err
	}
	heightUnits, err := r.ue("h264 pic_height_in_map_units_minus1")
	if err != nil {
		return s, err
	}
	frameMBsOnly, err := r.bit("h264 frame_mbs_only_flag")
	if err != nil {
		return s, err
	}
	if frameMBsOnly == 0 {
		if _, merr := r.bit("h264 mb_adaptive_frame_field_flag"); merr != nil {
			return s, merr
		}
	}
	if _, derr := r.bit("h264 direct_8x8_inference_flag"); derr != nil {
		return s, derr
	}

	var cropLeft, cropRight, cropTop, cropBottom uint32
	cropping, err := r.bit("h264 frame_cropping_flag")
	if err != nil {
		return s, err
	}
	if cropping == 1 {
		if cropLeft, err = r.ue("h264 frame_crop_left_offset"); err != nil {
			return s, err
		}
		if cropRight, err = r.ue("h264 frame_crop_right_offset"); err != nil {
			return s, err
		}
		if cropTop, err = r.ue("h264 frame_crop_top_offset"); err != nil {
			return s, err
		}
		if cropBottom, err = r.ue("h264 frame_crop_bottom_offset"); err != nil {
			return s, err
		}
	}

	subW, subH, ok := subSampling(s.ChromaFormatIDC)
	if !ok {
		return s, fmt.Errorf("codec: h264 chroma %d: %w", s.ChromaFormatIDC, ErrUnsupportedParamSet)
	}
	// The cropping offsets are counted in chroma samples, not luma, so the
	// unit depends on the chroma format and on whether the picture is coded
	// as frames or field pairs.
	cropUnitX, cropUnitY := subW, subH*(2-int(frameMBsOnly))
	if s.ChromaFormatIDC == 0 || separateColourPlane {
		cropUnitX, cropUnitY = 1, 2-int(frameMBsOnly)
	}

	s.Width = (int(widthMBs)+1)*16 - cropUnitX*int(cropLeft+cropRight)
	s.Height = (2-int(frameMBsOnly))*(int(heightUnits)+1)*16 - cropUnitY*int(cropTop+cropBottom)
	if s.Width <= 0 || s.Height <= 0 {
		return s, fmt.Errorf("codec: h264 dimensions %dx%d: %w", s.Width, s.Height, ErrUnsupportedParamSet)
	}
	return s, nil
}

// maxRefFrameCycle bounds a device-supplied loop count so a malformed SPS
// cannot make the parser spin.
const maxRefFrameCycle = 256

// skipH264PicOrderCnt consumes the picture-order-count syntax, whose shape
// depends on the type. Nothing in it is needed downstream; it merely has to be
// stepped over exactly, because everything after it is bit-aligned to it.
func skipH264PicOrderCnt(r *bitReader, pocType uint32) error {
	switch pocType {
	case 0:
		if _, err := r.ue("h264 log2_max_pic_order_cnt_lsb_minus4"); err != nil {
			return err
		}
	case 1:
		if _, err := r.bit("h264 delta_pic_order_always_zero_flag"); err != nil {
			return err
		}
		if _, err := r.se("h264 offset_for_non_ref_pic"); err != nil {
			return err
		}
		if _, err := r.se("h264 offset_for_top_to_bottom_field"); err != nil {
			return err
		}
		n, err := r.ue("h264 num_ref_frames_in_pic_order_cnt_cycle")
		if err != nil {
			return err
		}
		if n > maxRefFrameCycle {
			return fmt.Errorf("codec: h264 num_ref_frames_in_pic_order_cnt_cycle %d: %w", n, ErrUnsupportedParamSet)
		}
		for range n {
			if _, err := r.se("h264 offset_for_ref_frame"); err != nil {
				return err
			}
		}
	}
	return nil
}

// skipH264ScalingLists steps over an explicit scaling matrix. The values are
// irrelevant to a container, but the list length depends on the deltas read so
// far, so it cannot be skipped by counting bits.
func skipH264ScalingLists(r *bitReader, lists int) error {
	for i := range lists {
		present, err := r.bit("h264 seq_scaling_list_present_flag")
		if err != nil {
			return err
		}
		if present == 0 {
			continue
		}
		size := 16
		if i >= 6 {
			size = 64
		}
		last, next := int32(8), int32(8)
		for range size {
			if next != 0 {
				delta, err := r.se("h264 delta_scale")
				if err != nil {
					return err
				}
				next = (last + delta + 256) % 256
			}
			if next != 0 {
				last = next
			}
		}
	}
	return nil
}

// ParseH265SPS reads an H.265 SPS NAL unit, with or without its two-byte NAL
// header.
func ParseH265SPS(nal []byte) (H265SPS, error) {
	var s H265SPS
	b := Unescape(nal)
	if len(b) >= 2 && (b[0]>>1)&0x3F == 33 {
		b = b[2:] // strip the NAL header
	}
	if len(b) < 13 {
		return s, fmt.Errorf("codec: h265 sps: %w", ErrShortParamSet)
	}

	r := &bitReader{b: b}
	if _, err := r.bits(4, "h265 sps_video_parameter_set_id"); err != nil {
		return s, err
	}
	maxSubLayers, err := r.bits(3, "h265 sps_max_sub_layers_minus1")
	if err != nil {
		return s, err
	}
	// Three bits, so it cannot exceed seven; bounded explicitly because the
	// value is copied into an hvcC record's numTemporalLayers field.
	s.MaxSubLayersMinus1, err = smallField("h265 sps_max_sub_layers_minus1", maxSubLayers, 7)
	if err != nil {
		return s, err
	}
	nesting, err := r.bit("h265 sps_temporal_id_nesting_flag")
	if err != nil {
		return s, err
	}
	s.TemporalIDNested = nesting == 1

	ptl, err := readProfileTierLevel(r, int(maxSubLayers))
	if err != nil {
		return s, err
	}
	s.GeneralPTL = ptl

	if _, ierr := r.ue("h265 sps_seq_parameter_set_id"); ierr != nil {
		return s, ierr
	}
	chroma, err := r.ue("h265 chroma_format_idc")
	if err != nil {
		return s, err
	}
	if chroma > 3 {
		return s, fmt.Errorf("codec: h265 chroma_format_idc %d: %w", chroma, ErrUnsupportedParamSet)
	}
	s.ChromaFormatIDC = uint8(chroma)
	if chroma == 3 {
		if _, cerr := r.bit("h265 separate_colour_plane_flag"); cerr != nil {
			return s, cerr
		}
	}
	width, err := r.ue("h265 pic_width_in_luma_samples")
	if err != nil {
		return s, err
	}
	height, err := r.ue("h265 pic_height_in_luma_samples")
	if err != nil {
		return s, err
	}

	var winLeft, winRight, winTop, winBottom uint32
	window, err := r.bit("h265 conformance_window_flag")
	if err != nil {
		return s, err
	}
	if window == 1 {
		if winLeft, err = r.ue("h265 conf_win_left_offset"); err != nil {
			return s, err
		}
		if winRight, err = r.ue("h265 conf_win_right_offset"); err != nil {
			return s, err
		}
		if winTop, err = r.ue("h265 conf_win_top_offset"); err != nil {
			return s, err
		}
		if winBottom, err = r.ue("h265 conf_win_bottom_offset"); err != nil {
			return s, err
		}
	}
	luma, err := r.ue("h265 bit_depth_luma_minus8")
	if err != nil {
		return s, err
	}
	chromaDepth, err := r.ue("h265 bit_depth_chroma_minus8")
	if err != nil {
		return s, err
	}
	// Bounded for the same reason as the H.264 path: these bytes are copied
	// verbatim into the hvcC record a player configures its decoder from.
	if s.BitDepthLumaMinus8, err = smallField("h265 bit_depth_luma_minus8", luma, maxBitDepthMinus8); err != nil {
		return s, err
	}
	if s.BitDepthChromaMinus8, err = smallField("h265 bit_depth_chroma_minus8", chromaDepth, maxBitDepthMinus8); err != nil {
		return s, err
	}

	subW, subH, ok := subSampling(s.ChromaFormatIDC)
	if !ok {
		return s, fmt.Errorf("codec: h265 chroma %d: %w", s.ChromaFormatIDC, ErrUnsupportedParamSet)
	}
	s.Width = int(width) - subW*int(winLeft+winRight)
	s.Height = int(height) - subH*int(winTop+winBottom)
	if s.Width <= 0 || s.Height <= 0 {
		return s, fmt.Errorf("codec: h265 dimensions %dx%d: %w", s.Width, s.Height, ErrUnsupportedParamSet)
	}
	return s, nil
}

// readProfileTierLevel reads profile_tier_level with profilePresentFlag set,
// returning the twelve general bytes the HEVC configuration record needs.
//
// The sub-layer blocks that follow carry nothing a container wants, but their
// length varies with the flags, so they must be read to stay bit-aligned with
// the syntax that follows.
func readProfileTierLevel(r *bitReader, maxSubLayersMinus1 int) ([12]byte, error) {
	var ptl [12]byte
	for i := range ptl {
		v, err := r.bits(8, "h265 profile_tier_level")
		if err != nil {
			return ptl, err
		}
		// Eight bits, so it always fits; stated rather than assumed because the
		// bit width and the destination width are declared in different places.
		ptl[i], err = smallField("h265 profile_tier_level", v, math.MaxUint8)
		if err != nil {
			return ptl, err
		}
	}

	profilePresent := make([]bool, maxSubLayersMinus1)
	levelPresent := make([]bool, maxSubLayersMinus1)
	for i := range maxSubLayersMinus1 {
		p, err := r.bit("h265 sub_layer_profile_present_flag")
		if err != nil {
			return ptl, err
		}
		l, err := r.bit("h265 sub_layer_level_present_flag")
		if err != nil {
			return ptl, err
		}
		profilePresent[i] = p == 1
		levelPresent[i] = l == 1
	}
	if maxSubLayersMinus1 > 0 {
		for range 8 - maxSubLayersMinus1 {
			if _, err := r.bits(2, "h265 reserved_zero_2bits"); err != nil {
				return ptl, err
			}
		}
	}
	for i := range maxSubLayersMinus1 {
		if profilePresent[i] {
			// The sub-layer profile block is 88 bits: the same profile, tier,
			// compatibility and constraint fields as the general one, minus
			// the level.
			for range 11 {
				if _, err := r.bits(8, "h265 sub_layer_profile"); err != nil {
					return ptl, err
				}
			}
		}
		if levelPresent[i] {
			if _, err := r.bits(8, "h265 sub_layer_level_idc"); err != nil {
				return ptl, err
			}
		}
	}
	return ptl, nil
}

// bitReader reads bits and Exp-Golomb values from an unescaped parameter set.
//
// Every read names the syntax element it is reading, so a truncated parameter
// set reports which field ran out rather than a bare "short read". On a fleet
// where one vendor's firmware truncates one field, that name is the difference
// between a five-minute diagnosis and a packet capture.
type bitReader struct {
	b   []byte
	pos int
}

func (r *bitReader) bit(what string) (uint32, error) {
	if r.pos >= len(r.b)*8 {
		return 0, fmt.Errorf("codec: %s: %w", what, ErrShortParamSet)
	}
	v := (r.b[r.pos/8] >> (7 - r.pos%8)) & 1
	r.pos++
	return uint32(v), nil
}

func (r *bitReader) bits(n int, what string) (uint32, error) {
	if r.pos+n > len(r.b)*8 {
		return 0, fmt.Errorf("codec: %s: %w", what, ErrShortParamSet)
	}
	var v uint32
	for range n {
		b, err := r.bit(what)
		if err != nil {
			return 0, err
		}
		v = v<<1 | b
	}
	return v, nil
}

// ue reads an unsigned Exp-Golomb value.
func (r *bitReader) ue(what string) (uint32, error) {
	zeros := 0
	for {
		b, err := r.bit(what)
		if err != nil {
			return 0, err
		}
		if b == 1 {
			break
		}
		zeros++
		if zeros > 31 {
			return 0, fmt.Errorf("codec: %s: exp-golomb prefix too long: %w", what, ErrUnsupportedParamSet)
		}
	}
	v, err := r.bits(zeros, what)
	if err != nil {
		return 0, err
	}
	return v + (1 << zeros) - 1, nil
}

// se reads a signed Exp-Golomb value.
func (r *bitReader) se(what string) (int32, error) {
	v, err := r.ue(what)
	if err != nil {
		return 0, err
	}
	// An Exp-Golomb value large enough to overflow the signed result is a
	// corrupt parameter set, not a very large offset. Reporting it beats
	// wrapping to a negative crop or a negative picture-order delta.
	if v > math.MaxInt32 {
		return 0, fmt.Errorf("codec: %s: value %d out of range: %w", what, v, ErrUnsupportedParamSet)
	}
	if v%2 == 0 {
		return -int32(v / 2), nil
	}
	return int32((v + 1) / 2), nil
}

// maxBitDepthMinus8 is the largest bit_depth_*_minus8 the specifications allow.
const maxBitDepthMinus8 = 6

// smallField narrows a bitstream field to a byte, refusing a value the
// specification does not permit rather than truncating it into a plausible one.
func smallField(what string, v, limit uint32) (uint8, error) {
	if v > limit || v > math.MaxUint8 {
		return 0, fmt.Errorf("codec: %s: value %d out of range: %w", what, v, ErrUnsupportedParamSet)
	}
	return uint8(v), nil
}
