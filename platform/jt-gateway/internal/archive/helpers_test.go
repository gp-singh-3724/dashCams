package archive

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"testing"
)

// clone copies a byte slice, so a test damaging one case's segment cannot
// corrupt the fixture every other case shares.
func clone(b []byte) []byte { return append([]byte(nil), b...) }

// discardLogger keeps the archiver's warnings out of test output. The
// interesting assertions are on counters, not on log lines.
func discardLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

// memSink is an in-memory [Sink].
//
// It is what makes "no test needs AWS credentials or a network" true for
// everything above the sink layer, and it records every Put so a test can wait
// on an upload rather than sleep until one has probably happened.
type memSink struct {
	mu      sync.Mutex
	objects map[string][]byte
	puts    chan string
	err     error
}

func newMemSink() *memSink {
	// The put channel is generously buffered so a test that never drains it
	// cannot deadlock the archiver's writer goroutine.
	return &memSink{objects: make(map[string][]byte), puts: make(chan string, 256)}
}

// failWith makes every subsequent Put fail, which is how the write-error path
// is exercised without an object store that can be broken on demand.
func (m *memSink) failWith(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.err = err
}

func (m *memSink) Put(_ context.Context, key string, seg []byte) error {
	m.mu.Lock()
	if m.err != nil {
		err := m.err
		m.mu.Unlock()
		return err
	}
	m.objects[key] = clone(seg)
	m.mu.Unlock()

	if m.puts != nil {
		m.puts <- key
	}
	return nil
}

func (m *memSink) GetRange(_ context.Context, key string, off, length int64) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	data, ok := m.objects[key]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, key)
	}
	if off > int64(len(data)) {
		return nil, fmt.Errorf("%w: offset %d past %d bytes", ErrBadRef, off, len(data))
	}
	if length <= 0 || off+length > int64(len(data)) {
		length = int64(len(data)) - off
	}
	return clone(data[off : off+length]), nil
}

// keys returns the stored segment keys in sorted order.
func (m *memSink) keys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]string, 0, len(m.objects))
	for k := range m.objects {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// gateSink blocks inside Put until the test releases it.
//
// This is how back-pressure is made deterministic: with the writer parked in
// an upload, the queue's depth is exactly known, so "the queue is full" is a
// state the test arranges rather than one it hopes for.
type gateSink struct {
	entered chan string
	release chan struct{}

	mu      sync.Mutex
	objects map[string][]byte
}

func newGateSink() *gateSink {
	return &gateSink{
		entered: make(chan string, 16),
		release: make(chan struct{}),
		objects: make(map[string][]byte),
	}
}

func (g *gateSink) Put(_ context.Context, key string, seg []byte) error {
	g.entered <- key
	<-g.release

	g.mu.Lock()
	defer g.mu.Unlock()
	g.objects[key] = clone(seg)
	return nil
}

func (g *gateSink) GetRange(_ context.Context, key string, off, length int64) ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	data, ok := g.objects[key]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, key)
	}
	if length <= 0 || off+length > int64(len(data)) {
		length = int64(len(data)) - off
	}
	return clone(data[off : off+length]), nil
}

// mustArchiver builds an archiver, failing the test rather than the caller.
func mustArchiver(t *testing.T, cfg Config) *Archiver {
	t.Helper()

	if cfg.Logger == nil {
		cfg.Logger = discardLogger()
	}
	a, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return a
}
