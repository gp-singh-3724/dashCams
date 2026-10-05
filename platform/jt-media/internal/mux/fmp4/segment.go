package fmp4

import (
	"encoding/binary"
	"fmt"
	"math"
	"time"

	"github.com/dashcams/platform/jt-media/internal/mux/codec"
	"github.com/dashcams/platform/jt-protocol/jt1078/au"
)

// TrackID is the track identifier used throughout. Every stream here carries
// exactly one video track, which is what CMAF wants: one media type per
// segment lineage, so a recorder can store, cut and re-mux tracks
// independently.
const TrackID = 1

// DefaultTimescale is the media timescale in ticks per second. JT/T 1078
// supplies millisecond timestamps, so a millisecond timescale represents them
// exactly and no rounding is introduced anywhere in the pipeline.
const DefaultTimescale uint32 = 1000

// InitSegment builds the initialisation segment (ftyp + moov) for a track.
//
// The sample entry is avc1 for H.264 and hvc1 for H.265. hvc1 rather than
// hev1 is deliberate: hvc1 declares that parameter sets live only in the
// sample entry and never in the samples, which is exactly what the framer
// upstream guarantees, and it is the form Safari requires.
func InitSegment(c au.Codec, params *au.ParamSets, timescale uint32) ([]byte, error) {
	if timescale == 0 {
		timescale = DefaultTimescale
	}
	// The codec is checked before the parameter sets, so an unsupported codec
	// reports the real problem rather than blaming the sets it never read.
	switch c {
	case au.CodecH264, au.CodecH265:
	case au.CodecUnknown:
		return nil, fmt.Errorf("fmp4: init segment: %s: %w", c, ErrCodecUnsupported)
	default:
		return nil, fmt.Errorf("fmp4: init segment: %s: %w", c, ErrCodecUnsupported)
	}
	if !params.Complete(c) {
		return nil, fmt.Errorf("fmp4: init segment for %s: %w", c, ErrIncompleteParams)
	}

	var (
		entry         []byte
		width, height int
		err           error
	)
	switch c {
	case au.CodecH265:
		entry, width, height, err = hvc1Entry(params)
	case au.CodecH264, au.CodecUnknown:
		entry, width, height, err = avc1Entry(params)
	default:
		entry, width, height, err = avc1Entry(params)
	}
	if err != nil {
		return nil, err
	}

	ftyp := box("ftyp",
		[]byte("iso5"), u32(512),
		[]byte("iso5"), []byte("iso6"), []byte("mp41"), []byte("cmfc"),
	)

	mvhd := fullBox("mvhd", 0, 0,
		u32(0),         // creation_time
		u32(0),         // modification_time
		u32(timescale), // timescale
		u32(0),         // duration: unknown for live
		u32(0x00010000),
		u16(0x0100),
		zeros(10),
		unityMatrix(),
		zeros(24),
		u32(TrackID+1), // next_track_ID
	)

	// tkhd flags 0x07 = track enabled, in movie, in preview.
	tkhd := fullBox("tkhd", 0, 0x000007,
		u32(0), u32(0),
		u32(TrackID),
		u32(0),
		u32(0), // duration
		zeros(8),
		u16(0), u16(0), // layer, alternate_group
		u16(0), u16(0), // volume (0 for video), reserved
		unityMatrix(),
		u32(uint32(u16Clamp(width))<<16), u32(uint32(u16Clamp(height))<<16),
	)

	mdhd := fullBox("mdhd", 0, 0,
		u32(0), u32(0),
		u32(timescale),
		u32(0),
		u16(0x55C4), // language "und"
		u16(0),
	)
	hdlr := fullBox("hdlr", 0, 0,
		u32(0),
		[]byte("vide"),
		zeros(12),
		[]byte("VideoHandler\x00"),
	)
	vmhd := fullBox("vmhd", 0, 0x000001, u16(0), u16(0), u16(0), u16(0))
	dref := fullBox("dref", 0, 0, u32(1), fullBox("url ", 0, 0x000001))
	dinf := box("dinf", dref)
	stsd := fullBox("stsd", 0, 0, u32(1), entry)
	stbl := box("stbl",
		stsd,
		fullBox("stts", 0, 0, u32(0)),
		fullBox("stsc", 0, 0, u32(0)),
		fullBox("stsz", 0, 0, u32(0), u32(0)),
		fullBox("stco", 0, 0, u32(0)),
	)
	minf := box("minf", vmhd, dinf, stbl)
	mdia := box("mdia", mdhd, hdlr, minf)
	trak := box("trak", tkhd, mdia)

	trex := fullBox("trex", 0, 0,
		u32(TrackID),
		u32(1), // default_sample_description_index
		u32(0), u32(0), u32(0),
	)
	mvex := box("mvex", trex)
	moov := box("moov", mvhd, trak, mvex)

	return cat(ftyp, moov), nil
}

// visualSampleEntry builds the fields every video sample entry shares.
func visualSampleEntry(typ string, width, height int, config []byte) []byte {
	compressor := make([]byte, 32) // compressorname: length byte then padding
	return box(typ,
		zeros(6), u16(1), // reserved, data_reference_index
		u16(0), u16(0), zeros(12), // pre_defined, reserved, pre_defined[3]
		u16(u16Clamp(width)), u16(u16Clamp(height)),
		u32(0x00480000), u32(0x00480000), // 72 dpi horizontal and vertical
		u32(0),
		u16(1), // frame_count
		compressor,
		u16(0x0018),        // depth
		[]byte{0xFF, 0xFF}, // pre_defined, always minus one
		config,
	)
}

func avc1Entry(params *au.ParamSets) (entry []byte, width, height int, err error) {
	sps, err := codec.ParseH264SPS(params.SPS)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("fmp4: avc1: %w", err)
	}
	rec := make([]byte, 0, 11+len(params.SPS)+len(params.PPS))
	rec = append(rec,
		0x01,
		sps.ProfileIDC,
		sps.ConstraintFlags,
		sps.LevelIDC,
		0xFF, // reserved bits then a four-byte NAL length size
		0xE1, // reserved bits then a single sequence parameter set
	)
	spsLen, err := nalRecordLen("sps", params.SPS)
	if err != nil {
		return nil, 0, 0, err
	}
	ppsLen, err := nalRecordLen("pps", params.PPS)
	if err != nil {
		return nil, 0, 0, err
	}
	rec = binary.BigEndian.AppendUint16(rec, spsLen)
	rec = append(rec, params.SPS...)
	rec = append(rec, 0x01)
	rec = binary.BigEndian.AppendUint16(rec, ppsLen)
	rec = append(rec, params.PPS...)

	return visualSampleEntry("avc1", sps.Width, sps.Height, box("avcC", rec)), sps.Width, sps.Height, nil
}

// nalRecordLen returns the sixteen-bit length a decoder configuration record
// carries for one parameter set.
//
// Both avcC and hvcC prefix each parameter set with a uint16 length, and the
// sets arrive from a device. Truncating one that does not fit does not produce
// a slightly wrong header, it produces a record whose declared length runs into
// the middle of the next field, so every player rejects the whole init segment
// and the failure surfaces as "the video does not play" with nothing to point
// at. Refusing here names the problem instead. Real parameter sets are tens of
// bytes; one that overflows this is corruption.
func nalRecordLen(name string, nal []byte) (uint16, error) {
	n := len(nal)
	if n < 0 || n > math.MaxUint16 {
		return 0, fmt.Errorf("fmp4: %s is %d bytes, too long for a decoder configuration record: %w",
			name, n, ErrIncompleteParams)
	}
	return uint16(n), nil
}

// hevcNALArray types, from ISO/IEC 23008-2.
const (
	hevcNALVPS byte = 32
	hevcNALSPS byte = 33
	hevcNALPPS byte = 34
)

func hvc1Entry(params *au.ParamSets) (entry []byte, width, height int, err error) {
	sps, err := codec.ParseH265SPS(params.SPS)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("fmp4: hvc1: %w", err)
	}

	numTemporalLayers := sps.MaxSubLayersMinus1 + 1
	var nested byte
	if sps.TemporalIDNested {
		nested = 1
	}

	rec := make([]byte, 0, 32+len(params.VPS)+len(params.SPS)+len(params.PPS))
	rec = append(rec, 0x01) // configurationVersion
	rec = append(rec, sps.GeneralPTL[:]...)
	rec = append(rec,
		0xF0, 0x00, // reserved bits then an unknown spatial segmentation
		0xFC,                          // reserved bits then an unknown parallelism type
		0xFC|sps.ChromaFormatIDC,      // reserved bits then the chroma format
		0xF8|sps.BitDepthLumaMinus8,   // reserved bits then the luma bit depth
		0xF8|sps.BitDepthChromaMinus8, // reserved bits then the chroma bit depth
		0x00, 0x00,                    // avgFrameRate, unknown for a live stream
		numTemporalLayers<<3|nested<<2|3, // constant frame rate unknown, four-byte NAL lengths
		0x03,                             // numOfArrays: VPS, SPS, PPS
	)
	for _, a := range []struct {
		name string
		typ  byte
		nal  []byte
	}{
		{"vps", hevcNALVPS, params.VPS},
		{"sps", hevcNALSPS, params.SPS},
		{"pps", hevcNALPPS, params.PPS},
	} {
		n, lerr := nalRecordLen(a.name, a.nal)
		if lerr != nil {
			return nil, 0, 0, lerr
		}
		// Array completeness is set: the sample entry holds every parameter set
		// of this type, which is what hvc1 promises.
		rec = append(rec, 0x80|a.typ)
		rec = binary.BigEndian.AppendUint16(rec, 1)
		rec = binary.BigEndian.AppendUint16(rec, n)
		rec = append(rec, a.nal...)
	}

	return visualSampleEntry("hvc1", sps.Width, sps.Height, box("hvcC", rec)), sps.Width, sps.Height, nil
}

// Sample is one coded picture ready for an mdat.
type Sample struct {
	// Data is the length-prefixed NAL units of one access unit.
	Data []byte
	// Duration is how long the sample is displayed.
	Duration time.Duration
	// CTSOffset is PTS minus DTS. It is zero for the B-frame-free streams
	// JT/T 1078 devices produce, but it is carried rather than assumed.
	CTSOffset time.Duration
	// Key reports a sync sample: an IDR or IRAP picture.
	Key bool
}

// Sample flags per ISO/IEC 14496-12 8.8.3.1.
const (
	// sampleFlagsKey marks a sync sample: it depends on nothing.
	sampleFlagsKey uint32 = 0x02000000
	// sampleFlagsDelta marks a non-sync sample: it depends on others and is
	// not a random-access point.
	sampleFlagsDelta uint32 = 0x01010000
)

// trun flags.
const (
	trunDataOffset      uint32 = 0x000001
	trunSampleDuration  uint32 = 0x000100
	trunSampleSize      uint32 = 0x000200
	trunSampleFlags     uint32 = 0x000400
	trunSampleCTSOffset uint32 = 0x000800
)

// MediaSegment builds one moof+mdat pair.
//
// It is exported and free of any I/O so that the same code produces live
// segments for a browser and stored segments for the recorder: a recording is
// literally the concatenation of the init segment and every media segment,
// which is what makes an archived clip playable by the same player as the
// live stream with no transcoding step.
func MediaSegment(sequence, timescale uint32, baseDecodeTime time.Duration, samples []Sample) ([]byte, error) {
	if len(samples) == 0 {
		return nil, ErrNoSamples
	}
	if timescale == 0 {
		timescale = DefaultTimescale
	}

	mdatSize := 8
	for _, s := range samples {
		mdatSize += len(s.Data)
	}

	entries := make([]byte, 0, len(samples)*16)
	for _, s := range samples {
		flags := sampleFlagsDelta
		if s.Key {
			flags = sampleFlagsKey
		}
		entries = append(entries, u32(u32ClampU64(scaleDuration(s.Duration, timescale)))...)
		entries = append(entries, u32(u32Clamp(len(s.Data)))...)
		entries = append(entries, u32(flags)...)
		cts := i32ClampU64(scaleDuration(s.CTSOffset, timescale))
		if s.CTSOffset < 0 {
			cts = -i32ClampU64(scaleDuration(-s.CTSOffset, timescale))
		}
		entries = append(entries, u32(u32FromI32(cts))...)
	}

	trunFlags := trunDataOffset | trunSampleDuration | trunSampleSize | trunSampleFlags | trunSampleCTSOffset
	buildMoof := func(dataOffset int32) []byte {
		mfhd := fullBox("mfhd", 0, 0, u32(sequence))
		// default-base-is-moof (0x020000) makes every offset relative to the
		// moof, which is what lets a segment be parsed with no knowledge of
		// where in the file it sits — the property that makes segments
		// independently storable.
		tfhd := fullBox("tfhd", 0, 0x020000, u32(TrackID))
		tfdt := fullBox("tfdt", 1, 0, u64(scaleDuration(baseDecodeTime, timescale)))
		trun := fullBox("trun", 1, trunFlags,
			u32(u32Clamp(len(samples))),
			u32(u32FromI32(dataOffset)),
			entries,
		)
		traf := box("traf", tfhd, tfdt, trun)
		return box("moof", mfhd, traf)
	}

	// The trun's data offset is measured from the start of the moof, so the
	// moof must be sized before the value can be written. Building it twice
	// with a fixed-width field is exact and cheaper than patching bytes.
	moof := buildMoof(0)
	moof = buildMoof(i32Clamp(len(moof) + 8))

	out := make([]byte, 0, len(moof)+mdatSize)
	out = append(out, moof...)
	out = binary.BigEndian.AppendUint32(out, uint32(mdatSize))
	out = append(out, "mdat"...)
	for _, s := range samples {
		out = append(out, s.Data...)
	}
	return out, nil
}

// StypBox returns a segment type box for standalone stored segments. Live
// delivery over MSE does not need it; a segment written to object storage does,
// because a player fetching it in isolation must be able to identify it.
func StypBox() []byte {
	return box("styp", []byte("msdh"), u32(0), []byte("msdh"), []byte("msix"))
}
