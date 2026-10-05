// Package refdec is a deliberately naive REFERENCE DECODER for JT/T 808.
//
// # This is a test oracle. It must never be used in production.
//
// The production JT/T 808 decoder in this module was written clean-room, with
// no third-party implementation to check it against. That leaves the protocol
// layer without a correctness oracle, which is its single largest risk. This
// package is that oracle: an independent second implementation, written from
// the specification alone, by an author who did not read the production
// framing, header, codec, or body code.
//
// Because the two implementations must fail independently, this package is
// written to be obviously correct rather than fast. It allocates freely, copies
// instead of aliasing, indexes with explicit bounds checks, and never tries to
// be clever. Slow and clearly right is exactly what an oracle should be. When
// the two implementations disagree, a human reads both and decides which is
// wrong, so this one must be readable above all else.
//
// Two rules follow from that and are not negotiable:
//
//  1. Never use this package on a production decode path. It is unoptimised on
//     purpose and its error handling favours diagnosis over throughput.
//  2. Never "improve" this package by consulting the production implementation.
//     An oracle that copies the code it checks proves nothing. If this decoder
//     and the production decoder disagree, fix whichever one the specification
//     says is wrong, from the specification.
//
// # How accidental production use is discouraged
//
// The mechanism chosen here is a naming convention rather than a build tag,
// because a build tag that hides every file would leave "go test ./..." with no
// files to compile and would quietly stop running the oracle's own tests.
//
// Every exported type and function in this package is prefixed with the word
// Oracle: [OracleDecodeFrame], [OracleFrame], [OracleField], [OracleNormalise],
// and so on. Error values keep Go's conventional ErrXxx form so they read
// correctly at call sites. A production import therefore reads as
// refdec.OracleDecodeFrame, which is hard to write by accident and trivial to
// find in review or with a grep for "refdec.Oracle" outside _test.go files.
//
// # Wiring the differential test
//
// A differential test lives outside this package (it may import both this
// package and the production decoder; this package imports neither). The shape
// is always the same three steps.
//
// Step one, decode the same bytes with both implementations:
//
//	ref, refErr := refdec.OracleDecodeFrame(pkt, refdec.OracleOptions{
//		Location: time.FixedZone("UTC+8", 8*60*60),
//		Dialect:  profile.DialectAuto,
//	})
//	prod, prodErr := decodeWithProduction(pkt) // whatever the real entry point is
//
// The production call is written as a one-line shim on purpose: the author of
// this package deliberately never read the production decoder, so its exact
// signature is the differential test's business, not this package's.
//
// Step two, agree on acceptance. The two must agree on whether the frame is
// decodable at all; only the fact of failure is compared, never the message
// text, because the two implementations word their errors differently:
//
//	if (refErr != nil) != (prodErr != nil) {
//		t.Fatalf("acceptance mismatch: ref=%v prod=%v", refErr, prodErr)
//	}
//	if refErr != nil {
//		return // both rejected; nothing further to compare
//	}
//
// Step three, project both onto the normalised comparison form and diff. The
// oracle side is projected by [OracleNormalise]. The production side is
// projected by a small adapter that the differential test owns, which walks the
// production result and emits [OracleNormField] values using the same paths,
// offsets, and value rendering rules documented on [OracleNormField]:
//
//	want := refdec.OracleNormalise(ref)
//	got := projectProduction(prod) // adapter owned by the differential test
//	for _, d := range refdec.OracleDiff(want, got) {
//		t.Error(d)
//	}
//
// Keeping the adapter in the test, not in this package, is deliberate: it means
// this package has no knowledge whatsoever of the production types, so it
// cannot drift toward them.
//
// Offsets in every emitted field are measured from the first header byte of the
// UNESCAPED frame payload, so they are comparable regardless of how either
// implementation buffers the escaped wire bytes. See [OracleField].
package refdec
