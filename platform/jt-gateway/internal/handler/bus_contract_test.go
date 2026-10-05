package handler_test

import (
	"github.com/dashcams/platform/jt-gateway/internal/handler"
	"github.com/dashcams/platform/jt-runtime/bus"
)

// The bus publisher is the gateway's event and finding sink. If these
// assertions stop compiling, the gateway can no longer publish anything.
//
// They live here rather than beside the publisher because the bus moved into
// the shared runtime module when the media plane started using it, and a shared
// module must not import the gateway's internals. The contract still needs
// asserting somewhere, and this is the side that depends on it.
//
// Compile-time assertions rather than a test body on purpose: a typed nil is
// never equal to a nil interface, so any runtime check here would be checking
// nothing.
var (
	_ handler.EventSink   = (*bus.Publisher)(nil)
	_ handler.FindingSink = (*bus.Publisher)(nil)
)
