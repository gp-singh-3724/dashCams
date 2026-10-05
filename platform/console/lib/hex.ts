// Wire-byte helpers for the packet inspector.
//
// The gateway hands the console a frame as the escaped bytes that crossed the
// wire, but every decoded field and every finding is located in the *unescaped*
// payload (see jt808/refdec: offset zero is the high byte of the message id and
// the checksum sits at the final offset). Those are two different coordinate
// spaces, and the whole value of the inspector rests on translating between
// them correctly: "the decoder says latitude is at offset 22" is only a proof if
// the four bytes it lights up in the dump are the four bytes that were on the
// wire.
//
// So this module dumps the wire exactly as captured — delimiters, escape pairs
// and all — and carries a map from payload offset to the wire byte span it was
// unescaped from. A payload byte that was transmitted as `7d 02` highlights as
// both of its wire bytes, which is the honest rendering: those two bytes are
// what the device actually sent for that one byte of payload.

/** JT/T 808 frame delimiter. Brackets every frame and never appears inside one. */
const DELIMITER = 0x7e;

/** JT/T 808 escape lead byte: `7d 01` -> `7d`, `7d 02` -> `7e`. */
const ESCAPE = 0x7d;

/** A half-open range of wire byte indices, `[start, end)`. */
export type WireSpan = readonly [start: number, end: number];

export type FrameBytes = {
  /** Every byte as captured, including delimiters and escape sequences. */
  readonly wire: Uint8Array;
  /** `spans[payloadOffset]` is the wire range that payload byte came from. */
  readonly spans: readonly WireSpan[];
  /** `payloadOf[wireIndex]` is the payload offset, or -1 for a delimiter. */
  readonly payloadOf: Int32Array;
  /**
   * Wire indices of an `7d` that is not followed by `01` or `02`. This is an
   * escaping violation: the frame cannot be unescaped as the spec defines it,
   * and it is one of the deviations the inspector exists to catch.
   */
  readonly escapeViolations: ReadonlySet<number>;
  /** Set when the hex string held a trailing half-byte, i.e. a truncated capture. */
  readonly truncated: boolean;
  /**
   * Wire indices the gateway redacted. These are real bytes the device sent —
   * a credential — withheld rather than missing, so they must render as
   * withheld and never as a plausible `00`.
   */
  readonly masked: ReadonlySet<number>;
};

/**
 * Parses a captured hex string into wire bytes.
 *
 * Returns null only when the string contains something that is not a hex digit;
 * an odd digit count is tolerated and reported as `truncated`, because a
 * capture cut short mid-byte is a real thing to look at rather than an error to
 * hide.
 */
export function parseFrameBytes(hex: string): FrameBytes | null {
  const clean = hex.replace(/[\s:_-]/g, "");
  // '.' is a masked byte, not corruption. The gateway redacts a credential in
  // place — byte for byte, so every offset stays where it was — and writes ".."
  // where the bytes were. Rejecting it here made the inspector declare the
  // capture damaged on exactly the two frames it exists to show: 0x0102
  // authentication and 0x8100 registration. Masking is the default, so this was
  // the default experience.
  if (/[^0-9a-fA-F.]/.test(clean)) return null;

  const truncated = clean.length % 2 === 1;
  const count = Math.floor(clean.length / 2);
  const wire = new Uint8Array(count);
  const masked = new Set<number>();
  for (let i = 0; i < count; i++) {
    const pair = clean.slice(i * 2, i * 2 + 2);
    if (pair.includes(".")) {
      // Withheld, not zero. parseInt would give NaN and the array would store
      // 0, which reads as a byte the device actually sent.
      masked.add(i);
      continue;
    }
    wire[i] = Number.parseInt(pair, 16);
  }
  return mapPayload(wire, truncated, masked);
}

function mapPayload(
  wire: Uint8Array,
  truncated: boolean,
  masked: ReadonlySet<number>,
): FrameBytes {
  const spans: WireSpan[] = [];
  const payloadOf = new Int32Array(wire.length).fill(-1);
  const escapeViolations = new Set<number>();

  // Only the outermost bytes are delimiters. Checking each end independently
  // matters because a frame captured on a decode failure may be missing one.
  let i = wire[0] === DELIMITER ? 1 : 0;
  let end = wire.length;
  if (end > i && wire[end - 1] === DELIMITER) end -= 1;

  while (i < end) {
    const b = wire[i];
    const next = i + 1 < end ? wire[i + 1] : undefined;
    if (b === ESCAPE) {
      if (next === 0x01 || next === 0x02) {
        payloadOf[i] = spans.length;
        payloadOf[i + 1] = spans.length;
        spans.push([i, i + 2]);
        i += 2;
        continue;
      }
      escapeViolations.add(i);
    }
    payloadOf[i] = spans.length;
    spans.push([i, i + 1]);
    i += 1;
  }

  return { wire, spans, payloadOf, escapeViolations, truncated, masked };
}

/**
 * Translates a payload offset and length into the wire range that covers it.
 *
 * Returns null when the range runs past the end of the payload. That is not a
 * defensive nicety: a field claiming bytes the frame does not contain is a
 * decoder bug, and the caller renders it as such rather than silently
 * highlighting whatever happens to be there.
 */
export function wireSpanFor(
  bytes: FrameBytes,
  offset: number,
  length: number,
): WireSpan | null {
  if (offset < 0 || length <= 0) return null;
  const first = bytes.spans[offset];
  const last = bytes.spans[offset + length - 1];
  if (first === undefined || last === undefined) return null;
  return [first[0], last[1]];
}

/** Expands a wire span to the individual indices it covers. */
export function spanIndices(span: WireSpan | null): number[] {
  if (span === null) return [];
  const out: number[] = [];
  for (let i = span[0]; i < span[1]; i++) out.push(i);
  return out;
}

export function inSpan(span: WireSpan | null, index: number): boolean {
  return span !== null && index >= span[0] && index < span[1];
}

/** Two hex digits, lower case, the way every packet dump renders a byte. */
export function hex8(byte: number): string {
  return byte.toString(16).padStart(2, "0");
}

/** The offset column of a hex dump: four digits is enough for a 1 KiB frame. */
export function offsetLabel(offset: number): string {
  return offset.toString(16).padStart(4, "0");
}

/**
 * Renders a message id the way the spec and every vendor document write it.
 *
 * Nobody has ever said "message 512" out loud. The table in JT/T 808-2019 is
 * indexed by 0x0200, and a console that prints the decimal makes the reader
 * convert in their head before they can find the row.
 */
export function msgIdLabel(id: number): string {
  return `0x${id.toString(16).padStart(4, "0").toUpperCase()}`;
}

/** ASCII pane rendering: printable US-ASCII as itself, everything else a dot. */
export function asciiOf(byte: number): string {
  return byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : ".";
}

export const BYTES_PER_ROW = 16;
