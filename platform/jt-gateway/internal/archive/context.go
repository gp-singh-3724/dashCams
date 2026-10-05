package archive

import (
	"context"

	"github.com/dashcams/platform/jt-protocol/canonical"
)

// ctxKey is the unexported type of this package's context key, so nothing
// outside can collide with it or read it by accident.
type ctxKey struct{}

// NewContext returns a context carrying the reference to the frame currently
// being decoded.
//
// The frame is archived once, at the top of the read loop, but it may produce
// several events further down — a location report carries alarms, and a
// registration produces both a lifecycle transition and a credential issue.
// Threading the reference through every decode signature to reach them would
// touch code that has nothing to do with archiving, so it travels on the
// context the same way the in-flight packet capture already does.
func NewContext(ctx context.Context, ref canonical.RawRef) context.Context {
	return context.WithValue(ctx, ctxKey{}, ref)
}

// RefFromContext returns the reference to the frame being decoded, or the zero
// reference when there is none.
//
// The zero value is the correct answer for an event that no frame produced —
// a connect or disconnect lifecycle transition — and for a frame the archiver
// dropped. In both cases [canonical.RawRef.Zero] reports true and consumers
// treat the event as having no archived source, which it does not.
func RefFromContext(ctx context.Context) canonical.RawRef {
	ref, ok := ctx.Value(ctxKey{}).(canonical.RawRef)
	if !ok {
		return canonical.RawRef{}
	}
	return ref
}
