// Package recorder writes live streams to object storage as playable fMP4.
//
// The media plane could deliver video but could not keep any, so the bucket the
// deployment provisions had no writer and nothing existed to review after an
// incident. This package is that writer.
//
// # Recording is opt-in, per stream
//
// Nothing is recorded until [Recorder.Start] names a stream, and [Recorder.Stop]
// ends it. That default is a cost decision, not a safety valve. A fleet of a
// thousand vehicles with four channels each, recorded continuously at 1 Mbit/s,
// is around forty terabytes a day of footage nobody will ever watch — the
// storage bill alone dwarfs the compute the platform runs on, and the retention
// obligations that come with keeping video of people are worse. What a fleet
// actually wants is the two minutes around a harsh-braking event, started by
// whatever decided the event mattered. So the control surface is a pair of
// calls, and the policy for when to make them lives above this package.
//
// # A recorder is just another subscriber
//
// The hub already fans one publisher's frames out to many consumers behind
// [hub.Sink], and it already guarantees that no consumer can stall a publisher.
// Recording therefore attaches exactly the way HTTP delivery does — subscribe,
// receive frames, mux, detach — rather than tapping ingest. Tapping ingest
// would have meant a second copy of the frame path, a second place for the
// GOP-cache and drop-forward rules to be got wrong, and a recorder that could
// stall a device's read loop. As a subscriber it can do neither.
//
// # Nothing here blocks a device or a viewer
//
// Two layers keep a slow object store away from the live path:
//
//   - The hub's own bounded queue. If this package were slow, the hub would
//     drop its queue and resynchronise it at the next key frame, exactly as it
//     does for a slow browser. Ingest and every other viewer keep running.
//   - This package's bounded queue. Muxing happens on the subscriber goroutine
//     and is pure CPU; the object-store PUT happens on one background writer.
//     A sealed segment that finds the queue full is dropped whole and counted
//     in [Stats.Dropped], never waited on. So an object store that is slower
//     than the stream costs whole segments — a recording with gaps at segment
//     boundaries — and never costs a frame of live video.
//
// Losing a whole segment rather than trickling frames is deliberate: every
// segment that does get written stays independently playable, which is the
// property an operator reviewing footage depends on.
//
// # Every stored segment is a file that plays on its own
//
// A stored fMP4 fragment without its initialisation segment is not video, it is
// an unplayable blob — and it is an unplayable blob that a recorder happily
// produces for hours before anybody tries to watch one. So every object written
// here is ftyp + moov + styp + one or more moof/mdat pairs: a complete, standalone
// MP4 file whose first fragment starts on a key frame. A segment is only ever
// opened on a key frame, and when the decoder configuration changes or the hub
// signals that it dropped frames, the open segment is sealed so that the
// discontinuity lands on a file boundary instead of inside a file.
//
// The muxing itself is [fmp4.Segmenter], the same code the .mp4 delivery
// endpoint drives. There is no second muxer to keep correct.
//
// # Stored segments share one timeline, and the second one does not start at zero
//
// Every segment in a recording carries a tfdt on the recording's own timeline,
// so segment two opens at 4s, segment five at 16s, and so on. Opening one of
// those files directly therefore shows its offset as leading emptiness: a
// player that trusts the timeline sits on a blank frame for sixteen seconds
// before the pictures start. That looks like a bug and is not one, so it is
// worth being explicit about why it stays.
//
// Rebasing each segment to zero would break the thing the segments are for. A
// recording is its init segment followed by its media segments concatenated,
// and it is fed to a player by appending them to one MSE source buffer in
// order. Segments that each began at zero would overlap, and a player handed
// them would either play the first segment repeatedly or seek unpredictably —
// trading a cosmetic oddity in a file nobody normally opens alone for a broken
// recording in the path everybody uses. Nor can an edit list fix it: the edit
// would have to differ per segment, and the moov it lives in is built once per
// decoder configuration and copied verbatim into every segment of that
// lineage, which is exactly what makes each object standalone.
//
// So the running tfdt is correct for delivery, correct for concatenation, and
// merely surprising for a single object inspected on its own. [SegmentInfo]
// carries StartedAt, EndedAt and MediaDuration for that case: they say where
// the segment sits and how much footage is in it without anyone having to read
// a tfdt. An operator extracting one file to hand to somebody else should
// rebase it at that point, where the cost lands on the one file being exported
// rather than on every recording the platform stores.
//
// # Keys
//
// Segment keys follow the gateway archive's precedent — prefix, then an hour
// partition, then the stream, then a filename carrying the node, a timestamp
// and a per-run token:
//
//	recordings/2026/08/19/14/013012345678/ch1/media-20260819T142530.000Z-3f2a1b0c-000001.mp4
//
// The hour partition first is what makes the archive sort chronologically and
// what lets S3 lifecycle rules and prefix-scoped IAM address a time range. The
// node identifier keeps two media nodes sharing one bucket from colliding, the
// run token keeps a restarted node from overwriting its own previous segments,
// and the terminal and channel make every object attributable to the camera it
// came from without opening it.
//
// Time comes from an injected [clock.Clock], so the duration roll is exercised
// by advancing a fake rather than by waiting.
package recorder
