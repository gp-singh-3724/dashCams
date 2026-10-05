// Just enough ISO-BMFF parsing to configure a SourceBuffer correctly.
//
// Media Source Extensions needs the exact RFC 6381 codec string up front —
// `video/mp4; codecs="avc1.640029"` — and neither /streams nor the container
// itself announces it: /streams reports only the codec family ("h264",
// "h265"). Guessing a profile and level is how players end up either refusing
// a stream the browser could have played or accepting one it cannot decode,
// so the init segment the media server actually sent is read instead. The
// muxer emits ftyp+moov as the first bytes of the response (fmp4.InitSegment),
// which makes this cheap: buffer until moov is whole, read avcC or hvcC, then
// open the SourceBuffer with the truth.
//
// Only the boxes on the path to the sample entry are understood. Everything
// else is skipped by size, which is what makes an 80-line parser sufficient.

/** A fully parsed initialisation segment. */
export type InitSegment = {
  /** Offset just past the moov box: where media segments begin. */
  end: number;
  /** RFC 6381 codec string, e.g. "avc1.42E01E" or "hvc1.1.6.L93.B0". */
  codec: string;
  /** MSE mime type built from {@link codec}. */
  mime: string;
  width: number;
  height: number;
};

/** Thrown when the bytes are an MP4 this player cannot configure a decoder for. */
export class InitSegmentError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InitSegmentError";
  }
}

/**
 * Reads the initialisation segment out of the head of a stream.
 *
 * Returns null while `bytes` does not yet contain a complete moov box, so the
 * caller can simply feed it every chunk until it answers.
 */
export function readInitSegment(bytes: Uint8Array): InitSegment | null {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  for (let off = 0; off < bytes.byteLength; ) {
    const box = readBox(view, off, bytes.byteLength);
    if (!box) return null; // truncated: wait for more bytes
    if (box.type !== "moov") {
      off = box.end;
      continue;
    }
    const entry = findSampleEntry(view, box);
    return { end: box.end, ...entry };
  }
  return null;
}

/** The mime type to test before connecting, when only the codec family is known. */
export function candidateMime(codec: string): string {
  switch (codec.toLowerCase()) {
    // Baseline 3.0 and Main 3.1 are the floor of each family: a browser that
    // reports these unsupported cannot play any stream of that codec, which is
    // exactly the question a pre-flight check should ask.
    case "h264":
      return 'video/mp4; codecs="avc1.42E01E"';
    case "h265":
      return 'video/mp4; codecs="hvc1.1.6.L93.B0"';
    default:
      return "video/mp4";
  }
}

/** Whether this browser's MSE implementation accepts a mime type. */
export function isMimeSupported(mime: string): boolean {
  return (
    typeof MediaSource !== "undefined" &&
    typeof MediaSource.isTypeSupported === "function" &&
    MediaSource.isTypeSupported(mime)
  );
}

/** Whether MSE exists at all in this browser. */
export function hasMediaSource(): boolean {
  return typeof MediaSource !== "undefined";
}

type Box = {
  type: string;
  /** Offset of the first payload byte. */
  body: number;
  /** Offset just past the box. */
  end: number;
};

function readBox(view: DataView, off: number, limit: number): Box | null {
  if (off + 8 > limit) return null;
  let size = view.getUint32(off);
  let body = off + 8;
  if (size === 1) {
    // 64-bit size. The high word is discarded: a box larger than 4 GiB cannot
    // occur in an init segment, and Number cannot hold the full range anyway.
    if (off + 16 > limit) return null;
    if (view.getUint32(off + 8) !== 0) {
      throw new InitSegmentError("mp4: box larger than 4 GiB");
    }
    size = view.getUint32(off + 12);
    body = off + 16;
  } else if (size === 0) {
    // "To end of file" — meaningless while the file is still arriving.
    return null;
  }
  if (size < body - off) {
    // Smaller than its own header: the stream is not an MP4, and waiting for
    // more bytes would wait forever.
    throw new InitSegmentError(`mp4: box size ${size} at offset ${off}`);
  }
  const end = off + size;
  if (end > limit) return null; // truncated: wait for more bytes
  return { type: boxType(view, off + 4), body, end };
}

function boxType(view: DataView, off: number): string {
  return String.fromCharCode(
    view.getUint8(off),
    view.getUint8(off + 1),
    view.getUint8(off + 2),
    view.getUint8(off + 3),
  );
}

function findBox(
  view: DataView,
  from: number,
  to: number,
  type: string,
): Box | null {
  for (let off = from; off < to; ) {
    const box = readBox(view, off, to);
    if (!box) return null;
    if (box.type === type) return box;
    off = box.end;
  }
  return null;
}

/** Descends moov > trak > mdia > minf > stbl > stsd and decodes the sample entry. */
function findSampleEntry(
  view: DataView,
  moov: Box,
): Omit<InitSegment, "end"> {
  let box: Box | null = moov;
  for (const type of ["trak", "mdia", "minf", "stbl", "stsd"]) {
    box = findBox(view, box.body, box.end, type);
    if (!box) throw new InitSegmentError(`mp4: no ${type} box in the moov`);
  }
  // stsd is a FullBox with a 4-byte entry count before the entries.
  const entry = readBox(view, box.body + 8, box.end);
  if (!entry) throw new InitSegmentError("mp4: truncated sample description");

  // Every VisualSampleEntry carries 78 bytes of fixed fields before its
  // codec-specific configuration box.
  const config = entry.body + 78;
  const width = view.getUint16(entry.body + 24);
  const height = view.getUint16(entry.body + 26);

  switch (entry.type) {
    case "avc1":
    case "avc3": {
      const avcC = findBox(view, config, entry.end, "avcC");
      if (!avcC) throw new InitSegmentError("mp4: avc1 entry without avcC");
      const codec = avcCodec(view, avcC.body, entry.type);
      return { codec, mime: mimeFor(codec), width, height };
    }
    case "hvc1":
    case "hev1": {
      const hvcC = findBox(view, config, entry.end, "hvcC");
      if (!hvcC) throw new InitSegmentError("mp4: hvc1 entry without hvcC");
      const codec = hevcCodec(view, hvcC.body, entry.type);
      return { codec, mime: mimeFor(codec), width, height };
    }
    default:
      throw new InitSegmentError(
        `mp4: unsupported sample entry "${entry.type}"`,
      );
  }
}

function mimeFor(codec: string): string {
  return `video/mp4; codecs="${codec}"`;
}

/** avc1.PPCCLL from AVCDecoderConfigurationRecord bytes 1-3. */
function avcCodec(view: DataView, off: number, entryType: string): string {
  const profile = view.getUint8(off + 1);
  const compat = view.getUint8(off + 2);
  const level = view.getUint8(off + 3);
  return `${entryType}.${hex(profile)}${hex(compat)}${hex(level)}`;
}

/**
 * hvc1.PPP.CCCC.TLLL.BB… from HEVCDecoderConfigurationRecord bytes 1-12,
 * which are the general profile-tier-level fields verbatim.
 */
function hevcCodec(view: DataView, off: number, entryType: string): string {
  const ptl = off + 1;
  const first = view.getUint8(ptl);
  const space = first >> 6;
  const tier = (first >> 5) & 1;
  const profile = first & 0x1f;
  // The compatibility flags are written most-significant-bit first in the box
  // and least-significant-bit first in the codec string, so Main profile's
  // 0x60000000 becomes the familiar "6".
  const compat = reverseBits32(view.getUint32(ptl + 1));
  const level = view.getUint8(ptl + 11);

  const parts = [
    `${entryType}.${["", "A", "B", "C"][space] ?? ""}${profile}`,
    compat.toString(16).toUpperCase(),
    `${tier === 0 ? "L" : "H"}${level}`,
  ];
  // Six constraint bytes follow, but trailing zero bytes are omitted; every
  // real stream drops at least four of them.
  const constraints: string[] = [];
  for (let i = 0; i < 6; i++) constraints.push(hex(view.getUint8(ptl + 5 + i)));
  while (constraints.length > 0 && constraints[constraints.length - 1] === "00") {
    constraints.pop();
  }
  return [...parts, ...constraints].join(".");
}

function reverseBits32(v: number): number {
  let out = 0;
  for (let i = 0; i < 32; i++) out = (out << 1) | ((v >>> i) & 1);
  return out >>> 0;
}

function hex(v: number): string {
  return v.toString(16).toUpperCase().padStart(2, "0");
}
