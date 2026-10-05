package protocol

import "errors"

// Errors returned by [Codec] implementations.
//
// Note what is absent: there is no error for malformed device input. A frame
// the codec cannot explain produces a [Result] carrying [Finding] values, never
// an error. Errors here are reserved for failures of the platform's own
// contract, which a caller can act on.
var (
	// ErrUnsupportedCommand indicates the active device profile declares no
	// binding for a canonical command, by either transport. Callers should
	// surface this to the operator rather than retrying: it will never succeed.
	ErrUnsupportedCommand = errors.New("protocol: command unsupported by device profile")

	// ErrNotAuthenticated indicates a command was submitted for a session that
	// has not completed authentication.
	ErrNotAuthenticated = errors.New("protocol: session not authenticated")

	// ErrConfirmationRequired indicates a destructive command arrived without a
	// valid confirmation token.
	ErrConfirmationRequired = errors.New("protocol: destructive command requires confirmation")

	// ErrFrameTooLarge indicates a frame exceeded the transport's bound before
	// a delimiter was seen. Bounded framing is a memory-exhaustion guard.
	ErrFrameTooLarge = errors.New("protocol: frame exceeds maximum length")
)
