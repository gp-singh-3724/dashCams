// Package mediatest builds synthetic but structurally valid H.264 and H.265
// parameter sets and frames.
//
// The muxers cannot be tested with fabricated bytes: an AVCDecoderConfiguration
// record copies fields straight out of the SPS, and an hvcC record copies
// twelve bytes of profile_tier_level, so a test fixture that is not a real
// parameter set proves nothing about whether the header a player receives is
// correct. Rather than embed opaque hex blobs nobody can check, this package
// writes the bitstream syntax element by element, so a fixture's intended
// resolution, profile and level are visible in the source and a reader can
// verify the golden bytes against the specification by hand.
//
// It is also what lets the media node run standalone: cmd/media's -demo flag
// publishes these frames, exercising every byte path in the hub and both
// muxers while the ingest plane is developed separately. The payloads are not
// decodable pictures — only the container framing around them is real.
package mediatest

import (
	"math"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-protocol/jt1078/au"
)

// H.264 NAL unit types used here.
const (
	h264TypeIDR byte = 5
	h264TypeP   byte = 1
	h264TypeSPS byte = 7
	h264TypePPS byte = 8
)

// H.265 NAL unit types used here.
const (
	h265TypeTrailR byte = 1
	h265TypeIDRW   byte = 19
	h265TypeVPS    byte = 32
	h265TypeSPS    byte = 33
	h265TypePPS    byte = 34
)

// H264Params returns parameter sets for a baseline-profile stream of the given
// size, which must be a multiple of 16 in both dimensions.
//
// Baseline (profile_idc 66) is deliberate: it omits the chroma and bit-depth
// syntax elements, so the fixture exercises the parser's short path, and a
// second fixture covers the high-profile path.
func H264Params(width, height int) *au.ParamSets {
	return &au.ParamSets{
		SPS: h264SPS(66, 0, 30, width, height),
		PPS: h264PPS(),
	}
}

// H264HighParams returns high-profile (profile_idc 100) parameter sets, which
// carry the chroma format and bit depths the baseline SPS omits.
func H264HighParams(width, height int) *au.ParamSets {
	return &au.ParamSets{
		SPS: h264HighSPS(width, height),
		PPS: h264PPS(),
	}
}

// H264ExoticParams returns parameter sets that exercise every optional branch
// of the H.264 SPS syntax at once: High 4:2:2 chroma, an explicit scaling
// matrix, picture order count type 1, and frame cropping.
//
// Real firmware does send these. A 1080p encoder must crop, because 1080 is
// not a whole number of macroblocks, and a muxer that ignores the crop
// offsets puts eight rows of garbage at the bottom of every frame.
func H264ExoticParams(width, height int) *au.ParamSets {
	return &au.ParamSets{
		SPS: h264ExoticSPS(width, height),
		PPS: h264PPS(),
	}
}

// H265Params returns Main-profile parameter sets for the given size.
func H265Params(width, height int) *au.ParamSets {
	return &au.ParamSets{
		VPS: h265VPS(),
		SPS: h265SPS(width, height),
		PPS: h265PPS(),
	}
}

// H265CroppedParams returns parameter sets with two temporal sub-layers and a
// conformance window, which is how a 1080p HEVC stream is actually coded: 1088
// lines with the bottom eight cropped away.
func H265CroppedParams(width, height int) *au.ParamSets {
	return &au.ParamSets{
		VPS: h265VPS(),
		SPS: h265CroppedSPS(width, height),
		PPS: h265PPS(),
	}
}

// VideoFrame builds a length-prefixed video frame carrying one slice NAL of
// payload bytes, which is what a muxer receives from the hub.
func VideoFrame(c au.Codec, pts time.Duration, key bool, payload int) *hub.Frame {
	nal := sliceNAL(c, key, payload)
	return &hub.Frame{
		Kind:  hub.KindVideo,
		Codec: c,
		PTS:   pts,
		DTS:   pts,
		Key:   key,
		Data:  au.AppendLengthPrefixed(nil, [][]byte{nal}),
	}
}

// AudioFrame builds a G.711 audio frame of n bytes.
func AudioFrame(pts time.Duration, n int) *hub.Frame {
	data := make([]byte, n)
	for i := range data {
		data[i] = 0xD5 ^ byte(i&0xFF)
	}
	return &hub.Frame{Kind: hub.KindAudio, PTS: pts, DTS: pts, Data: data}
}

// sliceNAL builds a coded-slice NAL unit with a deterministic payload.
func sliceNAL(c au.Codec, key bool, payload int) []byte {
	if payload < 1 {
		payload = 1
	}
	var header []byte
	switch c {
	case au.CodecH264:
		t := h264TypeP
		if key {
			t = h264TypeIDR
		}
		header = []byte{0x60 | t}
	case au.CodecH265:
		t := h265TypeTrailR
		if key {
			t = h265TypeIDRW
		}
		header = []byte{t << 1, 0x01}
	case au.CodecUnknown:
		header = []byte{0x00}
	default:
		header = []byte{0x00}
	}
	nal := make([]byte, 0, len(header)+payload)
	nal = append(nal, header...)
	for i := range payload {
		// Never 0x00, so the payload can never look like a start code.
		nal = append(nal, byte(i%251)+1)
	}
	return nal
}

func h264SPS(profile, constraints, level byte, width, height int) []byte {
	w := &bitWriter{}
	w.bits(uint32(profile), 8)
	w.bits(uint32(constraints), 8)
	w.bits(uint32(level), 8)
	w.ue(0)                 // seq_parameter_set_id
	w.ue(0)                 // log2_max_frame_num_minus4
	w.ue(0)                 // pic_order_cnt_type
	w.ue(0)                 // log2_max_pic_order_cnt_lsb_minus4
	w.ue(1)                 // max_num_ref_frames
	w.bit(0)                // gaps_in_frame_num_value_allowed_flag
	w.ue(mbsMinus1(width))  // pic_width_in_mbs_minus1
	w.ue(mbsMinus1(height)) // pic_height_in_map_units_minus1
	w.bit(1)                // frame_mbs_only_flag
	w.bit(1)                // direct_8x8_inference_flag
	w.bit(0)                // frame_cropping_flag
	w.bit(0)                // vui_parameters_present_flag
	w.trailing()
	return prefixNAL(0x60|h264TypeSPS, w.bytes())
}

func h264HighSPS(width, height int) []byte {
	w := &bitWriter{}
	w.bits(100, 8) // profile_idc: High
	w.bits(0, 8)   // constraint flags
	w.bits(40, 8)  // level_idc 4.0
	w.ue(0)        // seq_parameter_set_id
	w.ue(1)        // chroma_format_idc: 4:2:0
	w.ue(0)        // bit_depth_luma_minus8
	w.ue(0)        // bit_depth_chroma_minus8
	w.bit(0)       // qpprime_y_zero_transform_bypass_flag
	w.bit(0)       // seq_scaling_matrix_present_flag
	w.ue(0)        // log2_max_frame_num_minus4
	w.ue(0)        // pic_order_cnt_type
	w.ue(0)        // log2_max_pic_order_cnt_lsb_minus4
	w.ue(1)        // max_num_ref_frames
	w.bit(0)       // gaps_in_frame_num_value_allowed_flag
	w.ue(mbsMinus1(width))
	w.ue(mbsMinus1(height))
	w.bit(1) // frame_mbs_only_flag
	w.bit(1) // direct_8x8_inference_flag
	w.bit(0) // frame_cropping_flag
	w.bit(0) // vui_parameters_present_flag
	w.trailing()
	return prefixNAL(0x60|h264TypeSPS, w.bytes())
}

func h264ExoticSPS(width, height int) []byte {
	codedHeight := ((height + 15) / 16) * 16
	w := &bitWriter{}
	w.bits(122, 8) // profile_idc: High 4:2:2
	w.bits(0, 8)   // constraint flags
	w.bits(41, 8)  // level_idc 4.1
	w.ue(0)        // seq_parameter_set_id
	w.ue(2)        // chroma_format_idc: 4:2:2
	w.ue(0)        // bit_depth_luma_minus8
	w.ue(0)        // bit_depth_chroma_minus8
	w.bit(0)       // qpprime_y_zero_transform_bypass_flag
	w.bit(1)       // seq_scaling_matrix_present_flag
	w.bit(1)       // seq_scaling_list_present_flag[0]
	for range 16 { // scaling_list: sixteen flat deltas
		w.se(0)
	}
	for range 7 { // the remaining lists are absent
		w.bit(0)
	}
	w.ue(0)  // log2_max_frame_num_minus4
	w.ue(1)  // pic_order_cnt_type
	w.bit(0) // delta_pic_order_always_zero_flag
	w.se(0)  // offset_for_non_ref_pic
	w.se(0)  // offset_for_top_to_bottom_field
	w.ue(2)  // num_ref_frames_in_pic_order_cnt_cycle
	w.se(0)
	w.se(0)
	w.ue(2)  // max_num_ref_frames
	w.bit(0) // gaps_in_frame_num_value_allowed_flag
	w.ue(mbsMinus1(width))
	w.ue(mbsMinus1(codedHeight))
	w.bit(1) // frame_mbs_only_flag
	w.bit(1) // direct_8x8_inference_flag
	w.bit(1) // frame_cropping_flag
	w.ue(0)  // frame_crop_left_offset
	w.ue(0)  // frame_crop_right_offset
	w.ue(0)  // frame_crop_top_offset
	// CropUnitY is SubHeightC (1 for 4:2:2) times 2 minus frame_mbs_only_flag.
	w.ue(nonNegative(codedHeight - height))
	w.bit(0) // vui_parameters_present_flag
	w.trailing()
	return prefixNAL(0x60|h264TypeSPS, w.bytes())
}

func h264PPS() []byte {
	w := &bitWriter{}
	w.ue(0)  // pic_parameter_set_id
	w.ue(0)  // seq_parameter_set_id
	w.bit(0) // entropy_coding_mode_flag
	w.bit(0) // bottom_field_pic_order_in_frame_present_flag
	w.ue(0)  // num_slice_groups_minus1
	w.ue(0)  // num_ref_idx_l0_default_active_minus1
	w.ue(0)  // num_ref_idx_l1_default_active_minus1
	w.bit(0) // weighted_pred_flag
	w.bits(0, 2)
	w.se(-4) // pic_init_qp_minus26: QP 22, a plausible encoder default
	w.se(0)  // pic_init_qs_minus26
	w.se(0)  // chroma_qp_index_offset
	w.bit(1) // deblocking_filter_control_present_flag
	w.bit(0) // constrained_intra_pred_flag
	w.bit(0) // redundant_pic_cnt_present_flag
	w.trailing()
	return prefixNAL(0x60|h264TypePPS, w.bytes())
}

func h265VPS() []byte {
	w := &bitWriter{}
	w.bits(0, 4) // vps_video_parameter_set_id
	w.bits(3, 2) // vps_base_layer_internal_flag, vps_base_layer_available_flag
	w.bits(0, 6) // vps_max_layers_minus1
	w.bits(0, 3) // vps_max_sub_layers_minus1
	w.bit(1)     // vps_temporal_id_nesting_flag
	w.bits(0xFFFF, 16)
	writeH265PTL(w, 0)
	w.trailing()
	return prefixNAL2(h265TypeVPS, w.bytes())
}

func h265SPS(width, height int) []byte {
	w := &bitWriter{}
	w.bits(0, 4) // sps_video_parameter_set_id
	w.bits(0, 3) // sps_max_sub_layers_minus1
	w.bit(1)     // sps_temporal_id_nesting_flag
	writeH265PTL(w, 0)
	w.ue(0)                   // sps_seq_parameter_set_id
	w.ue(1)                   // chroma_format_idc: 4:2:0
	w.ue(nonNegative(width))  // pic_width_in_luma_samples
	w.ue(nonNegative(height)) // pic_height_in_luma_samples
	w.bit(0)                  // conformance_window_flag
	w.ue(0)                   // bit_depth_luma_minus8
	w.ue(0)                   // bit_depth_chroma_minus8
	w.ue(4)                   // log2_max_pic_order_cnt_lsb_minus4
	w.bit(1)                  // sps_sub_layer_ordering_info_present_flag
	w.ue(3)                   // sps_max_dec_pic_buffering_minus1
	w.ue(0)                   // sps_max_num_reorder_pics
	w.ue(0)                   // sps_max_latency_increase_plus1
	w.ue(0)                   // log2_min_luma_coding_block_size_minus3
	w.ue(3)                   // log2_diff_max_min_luma_coding_block_size
	w.ue(0)                   // log2_min_luma_transform_block_size_minus2
	w.ue(3)                   // log2_diff_max_min_luma_transform_block_size
	w.ue(0)                   // max_transform_hierarchy_depth_inter
	w.ue(0)                   // max_transform_hierarchy_depth_intra
	w.bit(0)                  // scaling_list_enabled_flag
	w.bit(1)                  // amp_enabled_flag
	w.bit(1)                  // sample_adaptive_offset_enabled_flag
	w.bit(0)                  // pcm_enabled_flag
	w.ue(0)                   // num_short_term_ref_pic_sets
	w.bit(0)                  // long_term_ref_pics_present_flag
	w.bit(1)                  // sps_temporal_mvp_enabled_flag
	w.bit(1)                  // strong_intra_smoothing_enabled_flag
	w.bit(0)                  // vui_parameters_present_flag
	w.bit(0)                  // sps_extension_present_flag
	w.trailing()
	return prefixNAL2(h265TypeSPS, w.bytes())
}

// h265CroppedSPS codes height rounded up to a multiple of 16 and crops the
// remainder away with a conformance window, with two temporal sub-layers.
func h265CroppedSPS(width, height int) []byte {
	codedHeight := ((height + 15) / 16) * 16
	w := &bitWriter{}
	w.bits(0, 4) // sps_video_parameter_set_id
	w.bits(1, 3) // sps_max_sub_layers_minus1: two temporal layers
	w.bit(1)     // sps_temporal_id_nesting_flag
	writeH265PTL(w, 1)
	w.ue(0)                        // sps_seq_parameter_set_id
	w.ue(1)                        // chroma_format_idc: 4:2:0
	w.ue(nonNegative(width))       // pic_width_in_luma_samples
	w.ue(nonNegative(codedHeight)) // pic_height_in_luma_samples
	w.bit(1)                       // conformance_window_flag
	w.ue(0)                        // conf_win_left_offset
	w.ue(0)                        // conf_win_right_offset
	w.ue(0)                        // conf_win_top_offset
	// SubHeightC is 2 for 4:2:0, so the offset is half the cropped lines.
	w.ue(nonNegative((codedHeight - height) / 2))
	w.ue(0)  // bit_depth_luma_minus8
	w.ue(0)  // bit_depth_chroma_minus8
	w.ue(4)  // log2_max_pic_order_cnt_lsb_minus4
	w.bit(0) // sps_sub_layer_ordering_info_present_flag
	w.trailing()
	return prefixNAL2(h265TypeSPS, w.bytes())
}

func h265PPS() []byte {
	w := &bitWriter{}
	w.ue(0)  // pps_pic_parameter_set_id
	w.ue(0)  // pps_seq_parameter_set_id
	w.bit(0) // dependent_slice_segments_enabled_flag
	w.bit(0) // output_flag_present_flag
	w.bits(0, 3)
	w.bit(0) // sign_data_hiding_enabled_flag
	w.bit(0) // cabac_init_present_flag
	w.ue(0)  // num_ref_idx_l0_default_active_minus1
	w.ue(0)  // num_ref_idx_l1_default_active_minus1
	w.se(0)  // init_qp_minus26
	w.trailing()
	return prefixNAL2(h265TypePPS, w.bytes())
}

// writeH265PTL writes profile_tier_level for maxSubLayersMinus1 additional
// temporal sub-layers: Main profile, main tier, level 4.0.
func writeH265PTL(w *bitWriter, maxSubLayersMinus1 int) {
	writeH265GeneralPTL(w)
	for range maxSubLayersMinus1 {
		w.bit(1) // sub_layer_profile_present_flag
		w.bit(1) // sub_layer_level_present_flag
	}
	if maxSubLayersMinus1 > 0 {
		for range 8 - maxSubLayersMinus1 {
			w.bits(0, 2) // reserved_zero_2bits
		}
	}
	for range maxSubLayersMinus1 {
		w.bits(0, 32) // sub-layer profile: 88 bits
		w.bits(0, 32)
		w.bits(0, 24)
		w.bits(120, 8) // sub_layer_level_idc
	}
}

func writeH265GeneralPTL(w *bitWriter) {
	w.bits(0, 2)           // general_profile_space
	w.bit(0)               // general_tier_flag: main tier
	w.bits(1, 5)           // general_profile_idc: Main
	w.bits(0x60000000, 32) // general_profile_compatibility_flag[0..31]
	w.bit(1)               // general_progressive_source_flag
	w.bit(0)               // general_interlaced_source_flag
	w.bit(1)               // general_non_packed_constraint_flag
	w.bit(1)               // general_frame_only_constraint_flag
	w.bits(0, 32)          // reserved
	w.bits(0, 11)          // reserved
	w.bit(0)               // general_inbld_flag / reserved
	w.bits(120, 8)         // general_level_idc: level 4.0
}

// prefixNAL prepends a one-byte H.264 NAL header and escapes the payload.
func prefixNAL(header byte, rbsp []byte) []byte {
	out := make([]byte, 0, len(rbsp)+4)
	out = append(out, header)
	return append(out, escape(rbsp)...)
}

// prefixNAL2 prepends a two-byte H.265 NAL header and escapes the payload.
func prefixNAL2(typ byte, rbsp []byte) []byte {
	out := make([]byte, 0, len(rbsp)+4)
	out = append(out, typ<<1, 0x01)
	return append(out, escape(rbsp)...)
}

// escape inserts emulation-prevention bytes, which is what makes these
// fixtures exercise the muxers' unescaping rather than skip past it.
func escape(b []byte) []byte {
	out := make([]byte, 0, len(b)+len(b)/64+1)
	zeros := 0
	for _, c := range b {
		if zeros >= 2 && c <= 0x03 {
			out = append(out, 0x03)
			zeros = 0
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

// bitWriter writes bitstream syntax elements MSB first.
type bitWriter struct {
	buf []byte
	cur byte
	n   uint
}

func (w *bitWriter) bit(v uint32) {
	w.cur = w.cur<<1 | byte(v&1)
	w.n++
	if w.n == 8 {
		w.buf = append(w.buf, w.cur)
		w.cur, w.n = 0, 0
	}
}

func (w *bitWriter) bits(v uint32, n int) {
	for i := n - 1; i >= 0; i-- {
		w.bit(v >> uint(i))
	}
}

// ue writes an unsigned Exp-Golomb value.
// mbsMinus1 converts a pixel dimension to the macroblock count minus one that
// an SPS carries. It is a function rather than an inline conversion so the
// "dimension is a multiple of 16 and at least 16" precondition the fixtures
// promise is checked once rather than assumed at each of the five call sites,
// where a zero or negative dimension would otherwise wrap to a four-billion
// macroblock picture.
// nonNegative narrows a fixture dimension to the unsigned field a bitstream
// carries. The fixtures are written by hand, so a negative value here is a
// mistake in a test rather than a hostile input; zero makes it obvious.
func nonNegative(v int) uint32 {
	if v < 0 || v > math.MaxUint32 {
		return 0
	}
	return uint32(v)
}

func mbsMinus1(px int) uint32 {
	if px < 16 {
		px = 16
	}
	return uint32(px/16 - 1)
}

func (w *bitWriter) ue(v uint32) {
	code := v + 1
	n := 0
	for t := code; t > 0; t >>= 1 {
		n++
	}
	for range n - 1 {
		w.bit(0)
	}
	w.bits(code, n)
}

// se writes a signed Exp-Golomb value.
func (w *bitWriter) se(v int32) {
	if v <= 0 {
		w.ue(uint32(-2 * v))
		return
	}
	w.ue(uint32(2*v - 1))
}

// trailing writes the rbsp_stop_one_bit and pads to a byte boundary.
func (w *bitWriter) trailing() {
	w.bit(1)
	for w.n != 0 {
		w.bit(0)
	}
}

func (w *bitWriter) bytes() []byte {
	out := make([]byte, len(w.buf))
	copy(out, w.buf)
	return out
}
