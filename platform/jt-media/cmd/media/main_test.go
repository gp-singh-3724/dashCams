package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-runtime/clock"
)

func discardLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

func TestParseFlags(t *testing.T) {
	t.Parallel()

	o, err := parseFlags(nil)
	if err != nil {
		t.Fatalf("parseFlags(nil) error = %v", err)
	}
	if o.httpAddr != ":8090" || o.maxStreams != hub.DefaultMaxStreams || o.demo {
		t.Errorf("defaults = %+v", o)
	}

	o, err = parseFlags([]string{"-http", "127.0.0.1:0", "-demo", "-demo-streams", "2", "-log-level", "debug"})
	if err != nil {
		t.Fatalf("parseFlags() error = %v", err)
	}
	if o.httpAddr != "127.0.0.1:0" || !o.demo || o.demoStreams != 2 || o.logLevel != "debug" {
		t.Errorf("parsed = %+v", o)
	}

	if _, err := parseFlags([]string{"-nope"}); err == nil {
		t.Error("parseFlags() with an unknown flag returned nil")
	}
	if _, err := parseFlags([]string{"-h"}); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("parseFlags(-h) error = %v, want flag.ErrHelp", err)
	}
}

func TestNewLogger(t *testing.T) {
	t.Parallel()
	if newLogger(options{logJSON: true, logLevel: "warn"}) == nil {
		t.Error("newLogger() returned nil for JSON output")
	}
	if newLogger(options{logJSON: false, logLevel: "nonsense"}) == nil {
		t.Error("newLogger() returned nil for an unparsable level")
	}
}

// TestRunServesAndShutsDown is the standalone-operation claim under test: the
// node must build, bind, publish synthetic media and shut down cleanly with no
// ingest wired in at all.
func TestRunServesAndShutsDown(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())

	opts := options{
		httpAddr:      "127.0.0.1:0",
		maxStreams:    4,
		maxSubs:       4,
		queueFrames:   8,
		statsInterval: time.Millisecond,
		shutdownGrace: time.Second,
		demo:          true,
		demoStreams:   2,
	}

	done := make(chan error, 1)
	go func() { done <- run(ctx, opts, discardLogger()) }()

	time.Sleep(150 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run() error = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run() did not return after its context was cancelled")
	}
}

func TestRunReportsBindFailure(t *testing.T) {
	t.Parallel()
	err := run(context.Background(), options{httpAddr: "127.0.0.1:-1", shutdownGrace: time.Second}, discardLogger())
	if err == nil {
		t.Fatal("run() with an unusable address returned nil")
	}
}

func TestRunStatsLogsPeriodically(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fake := clock.NewFake(time.Unix(0, 0))
	h := hub.New(hub.Config{}, fake)
	defer func() { _ = h.Close() }()

	pub, err := h.Publisher(ctx, hub.StreamKey{TerminalID: "stats", Channel: 1})
	if err != nil {
		t.Fatalf("Publisher() error = %v", err)
	}
	if err := pub.Publish(ctx, &hub.Frame{Kind: hub.KindVideo, Key: true, Data: []byte{1, 2, 3}}); err != nil {
		t.Fatalf("Publish() error = %v", err)
	}

	sb := &syncBuffer{}
	log := slog.New(slog.NewTextHandler(sb, &slog.HandlerOptions{Level: slog.LevelInfo}))

	done := make(chan struct{})
	go func() {
		defer close(done)
		runStats(ctx, h, fake, time.Minute, log)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(sb.String(), "media statistics") && time.Now().Before(deadline) {
		fake.Advance(time.Minute)
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done

	if !strings.Contains(sb.String(), "media statistics") {
		t.Fatal("runStats() logged nothing after a tick")
	}
	if !strings.Contains(sb.String(), "dropped_frames") {
		t.Error("statistics omit dropped_frames, the counter that attributes choppy video to slow viewers")
	}
}

func TestRunStatsWithoutIntervalReturns(t *testing.T) {
	t.Parallel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runStats(context.Background(), hub.New(hub.Config{}, nil), clock.System{}, 0, discardLogger())
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("runStats() with a zero interval did not return")
	}
}

func TestRunDemoStopsWithContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	h := hub.New(hub.Config{MaxStreams: 1}, nil)
	defer func() { _ = h.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		// Two streams against a one-stream limit also exercises the failure
		// path, which must log rather than abort the node.
		runDemo(ctx, h, 2, discardLogger())
	}()

	time.Sleep(100 * time.Millisecond)
	if h.Len() != 1 {
		t.Errorf("Len() = %d, want 1", h.Len())
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runDemo() did not stop with its context")
	}
}

func TestRunDemoClampsStreamCount(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	h := hub.New(hub.Config{}, nil)
	defer func() { _ = h.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		runDemo(ctx, h, 0, discardLogger())
	}()
	time.Sleep(50 * time.Millisecond)
	if h.Len() != 1 {
		t.Errorf("Len() = %d, want 1 stream even when zero were requested", h.Len())
	}
	cancel()
	<-done
}

// syncBuffer is a log sink a test may read while a goroutine writes to it.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

var _ io.Writer = (*syncBuffer)(nil)
