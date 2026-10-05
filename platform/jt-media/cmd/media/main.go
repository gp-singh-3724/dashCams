// Command media runs the JT/T 1078 media node: it holds live streams in a
// fan-out hub and delivers them to viewers over HTTP as FLV or fMP4.
//
// Ingest — the JT/T 1078 TCP/UDP listener — is a separate package that feeds
// the hub through [hub.Source]. This binary therefore builds and runs with no
// ingest wired in at all, which is deliberate: the delivery path can be
// exercised, profiled and load-tested on its own. The -demo flag attaches a
// synthetic source for exactly that purpose.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/dashcams/platform/jt-media/internal/busfeed"
	"github.com/dashcams/platform/jt-media/internal/httpd"
	"github.com/dashcams/platform/jt-media/internal/hub"
	"github.com/dashcams/platform/jt-media/internal/ingest"
	"github.com/dashcams/platform/jt-media/internal/mediatest"
	"github.com/dashcams/platform/jt-media/internal/mux/fmp4"
	"github.com/dashcams/platform/jt-media/internal/pipeline"
	"github.com/dashcams/platform/jt-media/internal/recorder"
	"github.com/dashcams/platform/jt-media/internal/registry"
	"github.com/dashcams/platform/jt-protocol/jt1078/au"
	"github.com/dashcams/platform/jt-runtime/bus"
	"github.com/dashcams/platform/jt-runtime/clock"
	"github.com/dashcams/platform/jt-runtime/objstore"
)

// version is stamped at build time with -ldflags "-X main.version=...".
var version = "dev"

type options struct {
	httpAddr      string
	logLevel      string
	logJSON       bool
	maxStreams    int
	maxSubs       int
	queueFrames   int
	statsInterval time.Duration
	shutdownGrace time.Duration
	segmentMax    time.Duration
	ingestAddr    string
	demo          bool
	demoStreams   int
	natsURL       string
	tenantID      string
	nodeID        string
	advertiseHost string
	advertiseURL  string
	busInterval   time.Duration

	recordDir          string
	recordBucket       string
	recordRegion       string
	recordKMSKey       string
	recordSegment      time.Duration
	recordSegmentBytes int
	recordAll          bool
	orphanGrace        time.Duration
}

func parseFlags(args []string) (options, error) {
	var o options
	fs := flag.NewFlagSet("media", flag.ContinueOnError)
	fs.StringVar(&o.httpAddr, "http", ":8090", "address for the HTTP delivery server")
	fs.StringVar(&o.logLevel, "log-level", "info", "log level: debug, info, warn, error")
	fs.BoolVar(&o.logJSON, "log-json", true, "emit JSON logs")
	fs.IntVar(&o.maxStreams, "max-streams", hub.DefaultMaxStreams, "maximum concurrent live streams")
	fs.IntVar(&o.maxSubs, "max-subscribers", hub.DefaultMaxSubscribers, "maximum viewers per stream")
	fs.IntVar(&o.queueFrames, "queue-frames", hub.DefaultQueueFrames, "per-viewer queue depth before drop-forward")
	fs.DurationVar(&o.statsInterval, "stats-interval", 30*time.Second, "how often to log stream statistics")
	fs.DurationVar(&o.shutdownGrace, "shutdown-grace", 10*time.Second, "graceful shutdown budget")
	fs.DurationVar(&o.segmentMax, "segment-duration", fmp4.DefaultMaxSegmentDuration, "maximum fMP4 segment duration")
	fs.StringVar(&o.ingestAddr, "ingest-addr", ":1078",
		"listen address devices dial for media; empty disables ingest")
	fs.BoolVar(&o.demo, "demo", false, "attach a synthetic source so the delivery path runs without ingest")
	fs.IntVar(&o.demoStreams, "demo-streams", 1, "number of synthetic streams when -demo is set")
	fs.StringVar(&o.natsURL, "nats", "", "NATS URL; empty uses an in-process bus")
	fs.StringVar(&o.tenantID, "tenant", defaultTenant, "tenant that scopes published stream events")
	fs.StringVar(&o.nodeID, "node-id", "", "identifies this media instance; empty uses the hostname")
	fs.StringVar(&o.advertiseHost, "advertise-host", "",
		"host devices are told to dial for media, for the gateway's 0x9101 command; empty advertises no ingest address")
	fs.StringVar(&o.advertiseURL, "advertise-url", "",
		"public origin viewers fetch streams from, e.g. https://media-1.example.net")
	fs.DurationVar(&o.busInterval, "bus-interval", busfeed.DefaultInterval,
		"how often live streams are diffed onto the event bus")
	fs.StringVar(&o.recordDir, "record-dir", "",
		"record started streams under this directory; empty and no -record-bucket disables recording")
	fs.StringVar(&o.recordBucket, "record-bucket", "",
		"record started streams to this S3 bucket; empty and no -record-dir disables recording")
	fs.StringVar(&o.recordRegion, "record-region", "",
		"AWS region for -record-bucket; empty uses the ambient AWS configuration")
	fs.StringVar(&o.recordKMSKey, "record-kms-key", "",
		"KMS key id or ARN encrypting recorded segments; empty uses SSE-S3")
	fs.DurationVar(&o.recordSegment, "record-segment-duration", recorder.DefaultSegmentDuration,
		"wall-clock span one recorded segment covers before it is rolled")
	fs.IntVar(&o.recordSegmentBytes, "record-segment-bytes", recorder.DefaultSegmentBytes,
		"maximum bytes in one recorded segment before it is rolled")
	fs.DurationVar(&o.orphanGrace, "orphan-grace", ingest.NeverReapOrphans,
		"how long a stream the control plane never announced is kept before it is reset")
	fs.BoolVar(&o.recordAll, "record-all", false,
		"record every live stream; without it recording is started per stream by an operator")
	if err := fs.Parse(args); err != nil {
		return o, fmt.Errorf("media: flags: %w", err)
	}
	return o, nil
}

func main() {
	opts, err := parseFlags(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(2)
	}

	log := newLogger(opts)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)

	err = run(ctx, opts, log)
	// Signal handling is released before exiting rather than deferred, because
	// a deferred call does not run through os.Exit.
	stop()
	if err != nil {
		log.ErrorContext(ctx, "media node failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
	log.InfoContext(ctx, "media node stopped")
}

// openBus returns the event bus, in-process when no broker is configured.
//
// MemoryBus is not a stub: it is the supported single-process mode, so a
// bring-up rig behaves the way a deployed node does, minus the fan-out to other
// processes.
// demoIMEI returns a fifteen-digit identity for a synthetic stream.
//
// It looks like a real IMEI because every consumer above the hub demands one:
// bus subjects reject anything that is not fifteen digits, and the console
// addresses a stream by IMEI. Naming demo streams "demo0" made -demo exercise
// the delivery path but silently skip the publishing one, which is the half a
// bring-up rig most needs to see working.
//
// The 8999 prefix is outside the allocated Type Allocation Code range, so a
// synthetic stream can never collide with a real device.
func demoIMEI(i int) string {
	return fmt.Sprintf("8999%011d", i)
}

// runRecordAll records every stream the node carries, for as long as it carries
// it.
//
// The recorder is deliberately a mechanism with no policy: recording every
// channel of every device continuously is an enormous bill for footage nobody
// watches, so the default is to record nothing and let an operator choose. This
// is the other useful policy — a bring-up rig or a test fleet where the point is
// to capture everything — and it exists so that recording is reachable at all
// rather than a feature nothing can switch on.
//
// It diffs the hub the same way the bus feed does, and for the same reason: a
// callback from the hub would run on the ingest goroutine, putting object-store
// latency on the frame path.
func runRecordAll(
	ctx context.Context,
	h *hub.Hub,
	rec *recorder.Recorder,
	clk clock.Clock,
	interval time.Duration,
	log *slog.Logger,
) {
	if interval <= 0 {
		interval = busfeed.DefaultInterval
	}
	ticker := clk.NewTicker(interval)
	defer ticker.Stop()

	for {
		live := make(map[hub.StreamKey]struct{})
		for _, info := range h.Streams() {
			live[info.Key] = struct{}{}
			if rec.Recording(info.Key) {
				continue
			}
			if err := rec.Start(ctx, info.Key); err != nil {
				log.WarnContext(ctx, "could not start recording",
					slog.String("stream", info.Key.String()),
					slog.String("error", err.Error()))
				continue
			}
			log.InfoContext(ctx, "recording started", slog.String("stream", info.Key.String()))
		}

		// A stream that has gone must be stopped, or its final segment is never
		// sealed and the footage it holds is never written.
		for _, active := range rec.Recordings() {
			if _, ok := live[active.Stream]; ok {
				continue
			}
			if err := rec.Stop(active.Stream); err != nil {
				log.WarnContext(ctx, "could not stop recording",
					slog.String("stream", active.Stream.String()),
					slog.String("error", err.Error()))
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C():
		}
	}
}

// recordOptions carries the -record-* flags, so openRecorder does not take six
// strings whose order only the compiler checks.
type recordOptions struct {
	dir, bucket, region, kmsKey, node string
	segmentDuration                   time.Duration
	segmentBytes                      int
}

// openRecorder builds the stream recorder, returning nil when recording is off.
//
// Recording is off unless an operator names a destination, and a nil recorder
// is a working recorder that records nothing — so nothing downstream branches
// on it. A configured destination that cannot be opened fails startup rather
// than degrading to no recording: an operator who asked for footage and
// silently got none discovers it during the review it was meant to serve.
func openRecorder(
	ctx context.Context,
	log *slog.Logger,
	streams recorder.Streams,
	clk clock.Clock,
	segments fmp4.SegmentConfig,
	o recordOptions,
) (*recorder.Recorder, error) {
	var sink objstore.Sink

	switch {
	case o.dir != "" && o.bucket != "":
		return nil, errors.New("-record-dir and -record-bucket are mutually exclusive; pass one")

	case o.dir != "":
		s, err := objstore.NewDirSink(o.dir)
		if err != nil {
			return nil, fmt.Errorf("open recording store: %w", err)
		}
		log.InfoContext(ctx, "recording to disk", slog.String("dir", s.Root()))
		sink = s

	case o.bucket != "":
		client, err := objstore.LoadS3Client(ctx, o.region)
		if err != nil {
			return nil, fmt.Errorf("open recording store: %w", err)
		}
		s, err := objstore.NewS3Sink(objstore.S3Config{
			Client:   client,
			Bucket:   o.bucket,
			KMSKeyID: o.kmsKey,
		})
		if err != nil {
			return nil, fmt.Errorf("open recording store: %w", err)
		}
		log.InfoContext(ctx, "recording to s3",
			slog.String("bucket", o.bucket),
			slog.Bool("sse_kms", o.kmsKey != ""))
		sink = s

	default:
		log.InfoContext(ctx, "recording disabled",
			slog.String("impact", "live streams are delivered but nothing is retained"))
		return nil, nil
	}

	r, err := recorder.New(recorder.Config{
		Streams:         streams,
		Sink:            sink,
		Clock:           clk,
		Logger:          log,
		NodeID:          o.node,
		SegmentDuration: o.segmentDuration,
		SegmentBytes:    o.segmentBytes,
		Fragments:       segments,
	})
	if err != nil {
		return nil, fmt.Errorf("recorder: %w", err)
	}
	return r, nil
}

// defaultTenant scopes published events when none is configured. The platform
// is single-tenant in practice today; the seam exists so that isolating tenants
// later is not a migration through every subject and table.
const defaultTenant = "default"

func openBus(ctx context.Context, log *slog.Logger, url, node string) (bus.Bus, error) {
	if url == "" {
		log.InfoContext(ctx, "using in-process event bus")
		return bus.NewMemoryBus(bus.MemoryConfig{}), nil
	}
	b, err := bus.Connect(ctx, bus.NATSConfig{URL: url, Name: node, Logger: log})
	if err != nil {
		return nil, fmt.Errorf("connect to nats %q: %w", url, err)
	}
	log.InfoContext(ctx, "connected to nats", slog.String("url", url))
	return b, nil
}

// advertisedPort returns the TCP port from a listen address.
//
// It is the port a device is told to dial in a 0x9101 command, so an address
// with no parsable port advertises nothing rather than a wrong number the device
// would spend its retries failing against.
func advertisedPort(addr string) uint16 {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, perr := strconv.ParseUint(port, 10, 16)
	if perr != nil {
		return 0
	}
	return uint16(n)
}

func newLogger(o options) *slog.Logger {
	var level slog.Level
	if err := level.UnmarshalText([]byte(o.logLevel)); err != nil {
		level = slog.LevelInfo
	}
	hopts := &slog.HandlerOptions{Level: level}
	if o.logJSON {
		return slog.New(slog.NewJSONHandler(os.Stderr, hopts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, hopts))
}

func run(ctx context.Context, o options, log *slog.Logger) error {
	clk := clock.System{}
	h := hub.New(hub.Config{
		MaxStreams:     o.maxStreams,
		MaxSubscribers: o.maxSubs,
		QueueFrames:    o.queueFrames,
	}, clk)
	defer func() { _ = h.Close() }()

	srv := httpd.New(h, httpd.Config{
		Segments: fmp4.SegmentConfig{MaxSegmentDuration: o.segmentMax},
		Version:  version,
	}, log)

	// The ingest plane feeds the hub through the pipeline adapter, which is the
	// only place that knows both the byte-stream form arriving off the wire and
	// the muxer-ready form delivery wants.
	reg := registry.New(registry.Config{})
	adapter := pipeline.New(h, log)
	var ingestSrv *ingest.Server
	if o.ingestAddr != "" {
		// Orphans are kept, not reaped.
		//
		// A media connection is "orphaned" when it matches no registry entry —
		// no 0x9101 request this node was told about. The package default of
		// 60s then resets it, and because nothing in the binary ever calls
		// Registry.Expect, that described EVERY connection: no live view
		// survived a minute and every recording truncated at 60s, with a single
		// WARN line and a TCP reset as the only symptom.
		//
		// Zero is also right once the control plane does announce streams,
		// because it will not always be this node that hears about them: the
		// device dials whichever media node the load balancer picks. Reaping a
		// stream that is plainly arriving, and carries a terminal id and a
		// channel in every packet, would discard real footage to enforce a
		// bookkeeping expectation.
		ingestSrv = ingest.NewServer(ingest.Config{
			Addr:        o.ingestAddr,
			OrphanGrace: o.orphanGrace,
		}, reg, adapter, log)
	}

	// The media plane joins the bus so the console and the gateway learn which
	// node holds a stream. Without it the gateway has no media address to name
	// in a 0x9101 live-video command, and the console can only poll.
	// Defaulted here as well as on the flag, so that constructing options
	// programmatically — which every test does — is not a different contract
	// from parsing them.
	tenant := o.tenantID
	if tenant == "" {
		tenant = defaultTenant
	}

	node, err := busfeed.NodeToken(o.nodeID)
	if err != nil {
		return fmt.Errorf("media node id: %w", err)
	}
	b, err := openBus(ctx, log, o.natsURL, node)
	if err != nil {
		return err
	}
	feed, err := busfeed.New(busfeed.Config{
		Bus:      b,
		Source:   h,
		TenantID: tenant,
		Node: busfeed.NodeWire{
			ID:              node,
			IngestHost:      o.advertiseHost,
			IngestTCPPort:   advertisedPort(o.ingestAddr),
			DeliveryBaseURL: strings.TrimSuffix(o.advertiseURL, "/"),
		},
		Interval: o.busInterval,
		Clock:    clk,
		Logger:   log,
	})
	if err != nil {
		return fmt.Errorf("media bus feed: %w", err)
	}
	// Detached from the signal context for the same reason the gateway detaches
	// its archiver: srv.Serve drains live viewers after SIGTERM and ingest keeps
	// feeding them, so a feed that stopped at the signal would report every
	// stream ended seconds before it was true.
	if serr := feed.Start(context.WithoutCancel(ctx)); serr != nil {
		return fmt.Errorf("media bus feed: %w", serr)
	}

	rec, err := openRecorder(ctx, log, h, clk,
		fmp4.SegmentConfig{MaxSegmentDuration: o.segmentMax},
		recordOptions{
			dir:             o.recordDir,
			bucket:          o.recordBucket,
			region:          o.recordRegion,
			kmsKey:          o.recordKMSKey,
			node:            node,
			segmentDuration: o.recordSegment,
			segmentBytes:    o.recordSegmentBytes,
		})
	if err != nil {
		return err
	}

	log.InfoContext(ctx, "media node starting",
		slog.String("version", version),
		slog.String("http_addr", o.httpAddr),
		slog.String("ingest_addr", o.ingestAddr),
		slog.Int("max_streams", o.maxStreams),
		slog.Bool("demo", o.demo),
	)

	var wg sync.WaitGroup
	if ingestSrv != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// A closed listener on shutdown is the normal exit, not a failure.
			if serveErr := ingestSrv.Serve(ctx); serveErr != nil && ctx.Err() == nil {
				log.ErrorContext(ctx, "ingest server stopped",
					slog.String("error", serveErr.Error()))
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		// The final drain detaches from ctx internally, so a signal here stops
		// recording without failing the uploads that save the last segments.
		if rerr := rec.Run(ctx); rerr != nil {
			log.ErrorContext(ctx, "recorder stopped", slog.String("error", rerr.Error()))
		}
	}()
	// Removes a startup race: a node that stops before the writer goroutine is
	// scheduled would otherwise tear down a recorder that never ran.
	<-rec.Ready()

	if o.recordAll {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runRecordAll(ctx, h, rec, clk, o.busInterval, log)
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		runStats(ctx, h, clk, o.statsInterval, log)
	}()

	if o.demo {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runDemo(ctx, h, o.demoStreams, log)
		}()
	}

	err = srv.Serve(ctx, o.httpAddr, o.shutdownGrace)

	var ingestErr error
	if ingestSrv != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), o.shutdownGrace)
		//nolint:contextcheck // shutdownCtx is intentionally detached; see above
		ingestErr = ingestSrv.Shutdown(shutdownCtx)
		cancel()
	}

	// The feed closes before the hub, or it would see an empty snapshot and
	// report every stream "gone" rather than "node_shutdown"; and before the bus
	// drains, so its final stream-ended announcements reach the broker rather
	// than being abandoned in a transport that has already left.
	feedCtx, feedCancel := context.WithTimeout(context.WithoutCancel(ctx), o.shutdownGrace)
	feedErr := feed.Close(feedCtx)
	feedCancel()

	drainCtx, drainCancel := context.WithTimeout(context.WithoutCancel(ctx), o.shutdownGrace)
	busErr := b.Drain(drainCtx)
	drainCancel()

	// Recordings flush before the hub closes, so a segment that was being filled
	// reaches the object store instead of dying with its stream.
	recCtx, recCancel := context.WithTimeout(context.WithoutCancel(ctx), o.shutdownGrace)
	recErr := rec.Close(recCtx)
	recCancel()

	stopErr := h.Close()
	wg.Wait()
	return errors.Join(err, ingestErr, feedErr, busErr, recErr, stopErr)
}

// runStats logs a periodic summary. Drop counts are the number worth watching:
// they attribute choppy video to slow viewers rather than to lossy devices.
func runStats(ctx context.Context, h *hub.Hub, clk clock.Clock, every time.Duration, log *slog.Logger) {
	if every <= 0 {
		return
	}
	ticker := clk.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C():
			infos := h.Streams()
			var frames, bytes, dropped uint64
			viewers := 0
			for _, i := range infos {
				frames += i.Frames
				bytes += i.Bytes
				dropped += i.DroppedFrames
				viewers += i.Subscribers
			}
			log.InfoContext(ctx, "media statistics",
				slog.Int("streams", len(infos)),
				slog.Int("viewers", viewers),
				slog.Uint64("frames", frames),
				slog.Uint64("bytes", bytes),
				slog.Uint64("dropped_frames", dropped),
			)
		}
	}
}

// runDemo publishes synthetic streams.
//
// The frames are structurally valid — real parameter sets, real AVCC framing,
// real key-frame cadence — but the slice data is not a decodable picture. That
// is enough to exercise every byte path in the hub and both muxers, which is
// what this is for: proving the delivery plane runs standalone while ingest is
// developed separately.
func runDemo(ctx context.Context, h *hub.Hub, streams int, log *slog.Logger) {
	if streams <= 0 {
		streams = 1
	}
	var wg sync.WaitGroup
	for i := range streams {
		key := hub.StreamKey{TerminalID: demoIMEI(i), Channel: 1}
		// The demo publishes H.264; declaring it means a recorder started on the
		// first tick knows the codec rather than waiting for a frame to reveal it.
		pub, err := h.Publisher(ctx, key, hub.WithVideoCodec(au.CodecH264))
		if err != nil {
			log.ErrorContext(ctx, "demo publisher failed",
				slog.String("stream", key.String()),
				slog.String("error", err.Error()),
			)
			continue
		}
		log.InfoContext(ctx, "demo stream publishing", slog.String("stream", key.String()))
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { _ = pub.Close() }()
			publishDemo(ctx, pub, log)
		}()
	}
	wg.Wait()
}

func publishDemo(ctx context.Context, pub *hub.Publisher, log *slog.Logger) {
	const (
		fps      = 25
		interval = time.Second / fps
		gopSize  = 2 * fps // a key frame every two seconds, as devices send
	)
	params := mediatest.H264Params(1280, 720)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	var (
		n   int
		pts time.Duration
	)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			key := n%gopSize == 0
			f := mediatest.VideoFrame(au.CodecH264, pts, key, 1024)
			if n == 0 {
				f.Params = params
			}
			if err := pub.Publish(ctx, f); err != nil {
				if ctx.Err() == nil {
					log.WarnContext(ctx, "demo publish failed", slog.String("error", err.Error()))
				}
				return
			}
			n++
			pts += interval
		}
	}
}
