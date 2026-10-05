// Package objstore is the object-store seam both servers write through.
//
// It exists because two very different things need the same storage shape and
// neither should carry an S3 client of its own: the gateway archives raw device
// frames so that a decoded event can reference the exact bytes it came from,
// and the media plane records live video segments. Both write immutable blobs
// under a key and read ranges back out.
//
// The interface is deliberately Put-and-GetRange rather than an io.Writer.
// S3 has no append, so a design built around appending would work on the
// bring-up rig and then fail the first time it met the thing it was written
// for. Ranged reads are what let a caller locate one record inside a segment
// without fetching the whole object.
//
// Two implementations ship: DirSink for the bring-up rig and every test, and
// S3Sink for production. No test in this repository requires AWS credentials
// or network access.
package objstore
