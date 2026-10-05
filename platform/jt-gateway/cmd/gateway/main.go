// Command gateway is the JT/T 808 control-plane server.
//
// It accepts device connections, runs the registration and authentication
// exchange, decodes traffic into canonical events, and records everything it
// cannot explain as a protocol finding.
//
// Everything vendor-specific comes from device profiles on disk rather than
// from this binary, so pointing it at a new vendor is a configuration change.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dashcams/platform/jt-gateway/internal/api"
	"github.com/dashcams/platform/jt-gateway/internal/archive"
	"github.com/dashcams/platform/jt-gateway/internal/capture"
	"github.com/dashcams/platform/jt-gateway/internal/dispatch"
	"github.com/dashcams/platform/jt-gateway/internal/handler"
	"github.com/dashcams/platform/jt-gateway/internal/session"
	"github.com/dashcams/platform/jt-gateway/internal/store"
	"github.com/dashcams/platform/jt-gateway/internal/transport"
	"github.com/dashcams/platform/jt-gateway/migrations"
	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/profile"
	"github.com/dashcams/platform/jt-protocol/protocol"
	"github.com/dashcams/platform/jt-runtime/bus"
	"github.com/dashcams/platform/jt-runtime/clock"
	"github.com/dashcams/platform/jt-runtime/objstore"
)

func main() {
	if err := run(); err != nil && !errors.Is(err, transport.ErrServerClosed) {
		slog.Error("gateway exited", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

func run() error {
	var (
		addr          = flag.String("addr", ":7808", "listen address for device connections")
		profileDir    = flag.String("profiles", "./testdata/profiles", "device profile directory")
		bootstrapID   = flag.String("bootstrap", "baseline/probe", "profile bound before a device is identified")
		logLevel      = flag.String("log-level", "info", "debug, info, warn or error")
		logFormat     = flag.String("log-format", "text", "text or json")
		apiAddr       = flag.String("api-addr", ":7809", "operator API listen address; empty disables it")
		statsEvery    = flag.Duration("stats-interval", 30*time.Second, "how often to log counters")
		retentionDays = flag.Int("retention-days", store.DefaultLocationRetentionDays,
			"drop location partitions older than this many days; -1 keeps them forever")
		maintenanceEvery = flag.Duration("maintenance-interval", store.DefaultMaintenanceInterval,
			"how often to create location partitions ahead of need and drop those behind it")
		dsn    = flag.String("dsn", "", "Postgres DSN; empty runs without persistence")
		dsnEnv = flag.String("dsn-env", "",
			"read the Postgres DSN from this environment variable instead of -dsn")
		migrate      = flag.Bool("migrate", true, "apply pending migrations at startup when -dsn is set")
		natsURL      = flag.String("nats", "", "NATS URL; empty uses an in-process bus")
		natsReplicas = flag.Int("nats-replicas", 3,
			"JetStream replication factor for platform streams")
		natsMaxBytes = flag.Int64("nats-max-bytes", 32<<30,
			"per-stream size cap in bytes; zero is unbounded")
		nodeID   = flag.String("node-id", "", "identifies this gateway instance; empty uses the hostname")
		apiToken = flag.String("api-token", "",
			"bearer token required by the operator API; empty disables authentication")
		apiTokenEnv = flag.String("api-token-env", "",
			"read the operator API bearer token from this environment variable instead of -api-token")
		logEvents = flag.Bool("log-events", true,
			"log every decoded event and finding; invaluable on a bring-up rig and far too "+
				"expensive at fleet scale, where it is ~10k lines/second carrying position data")
		mediaHost = flag.String("media-host", "",
			"address devices are told to dial for live video, named in the 0x9101 command; "+
				"empty disables live-view commands")
		allowReveal = flag.Bool("allow-credential-reveal", false,
			"permit the packet inspector to disclose device authentication codes in the clear")
		archiveDir = flag.String("archive-dir", "",
			"archive raw device frames under this directory; empty disables archiving")
		archiveBucket = flag.String("archive-bucket", "",
			"archive raw device frames to this S3 bucket; empty disables archiving")
		archiveRegion = flag.String("archive-region", "",
			"AWS region for -archive-bucket; empty uses the ambient AWS configuration")
		archiveKMSKey = flag.String("archive-kms-key", "",
			"KMS key id or ARN encrypting archived frames; empty uses SSE-S3")
	)
	flag.Parse()

	log := newLogger(*logLevel, *logFormat)
	slog.SetDefault(log)

	databaseDSN, err := resolveDSN(*dsn, *dsnEnv)
	if err != nil {
		return err
	}

	// Same treatment as the DSN, for the same reason: a bearer token in a flag
	// is a bearer token in the process argument list and in whatever deployment
	// manifest set it.
	token, err := resolveSecret("-api-token", *apiToken, "-api-token-env", *apiTokenEnv)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	src := dirSource{root: *profileDir}
	bootstrap, err := loadProfile(src, *bootstrapID)
	if err != nil {
		return fmt.Errorf("load bootstrap profile %q: %w", *bootstrapID, err)
	}
	resolver, loaded, err := loadResolver(src, *profileDir, bootstrap)
	if err != nil {
		return fmt.Errorf("load device profiles: %w", err)
	}
	log.Info("profiles loaded",
		slog.String("bootstrap", bootstrap.ID),
		slog.Int("vendor_profiles", loaded))

	registry := session.NewRegistry()

	node, err := nodeToken(*nodeID)
	if err != nil {
		return err
	}
	tenant := canonical.TenantID("default")

	// Frame capture backs the console's packet inspector. It retains nothing
	// until switched on per device over the API, because holding raw device
	// traffic costs memory and, for a 0x0102 frame, holds a credential.
	frames := capture.NewRecorder(capture.Config{})

	// closers run in reverse order of registration during shutdown, so that
	// each layer is torn down only after everything that writes into it.
	var closers []func(context.Context) error
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		defer cancel()
		for i := len(closers) - 1; i >= 0; i-- {
			if cerr := closers[i](shutdownCtx); cerr != nil {
				log.ErrorContext(shutdownCtx, "shutdown step failed", slog.String("error", cerr.Error()))
			}
		}
	}()

	// The raw-frame archive is what makes canonical.RawRef mean anything:
	// events reference archived frames rather than carrying them, so until
	// something writes the archive every reference points at nothing. It is off
	// unless an operator names a destination, because archived frames include
	// 0x0102 authentication frames and therefore hold device credentials in
	// cleartext — see the internal/archive package documentation.
	arch, err := openArchive(ctx, log, archiveOptions{
		dir:    *archiveDir,
		bucket: *archiveBucket,
		region: *archiveRegion,
		kmsKey: *archiveKMSKey,
		node:   node,
	})
	if err != nil {
		return err
	}
	if arch != nil {
		// Detached from the signal context for the same reason the store's
		// sinks are: srv.Shutdown drains live connections after SIGTERM, and
		// those connections are still exchanging frames while it does.
		arch.Start(context.WithoutCancel(ctx))
		// Registered before the sinks so that it is closed last among them,
		// after everything that could still be handing it frames. An unflushed
		// final segment means every event decoded from it references bytes that
		// do not exist.
		closers = append(closers, arch.Close)
	}

	// Credentials default to memory. That is correct for a bring-up rig and
	// catastrophic in production, so it is stated loudly rather than left to be
	// discovered when a fleet stops authenticating after a restart.
	var credentials handler.CredentialStore = handler.NewMemoryCredentialStore()
	var st *store.Store
	// Held at this scope so the readiness probe can ping it; the persistence
	// branch below is the only thing that sets it.
	var pool *pgxpool.Pool
	var evSink *store.EventSink
	var fdSink *store.FindingSink

	if token == "" {
		log.WarnContext(ctx, "operator API is unauthenticated",
			slog.String("impact", "anything that can reach the API port can list devices, toggle capture and read findings"))
	}

	if databaseDSN == "" {
		log.WarnContext(ctx, "running without persistence",
			slog.String("impact", "device credentials are lost on restart; devices will not re-register"))
	} else {
		if st, pool, err = openStore(ctx, log, databaseDSN, *migrate, node, tenant); err != nil {
			return err
		}
		// The pool closes last, after every sink that writes through it has
		// flushed. Closing it earlier would turn a final flush into a batch of
		// connection errors and lose the very events shutdown was draining.
		closers = append(closers, func(context.Context) error { pool.Close(); return nil })

		credentials = store.NewCredentialStore(st)

		// Location partitions are created ahead of ingest and dropped behind
		// retention on a schedule. Nothing else frees location storage, and at
		// the fleet target the table gains roughly 274 GB a day against a
		// ceiling it would otherwise reach in under two.
		maint, merr := store.NewMaintainer(store.MaintenanceConfig{
			Store:     st,
			Interval:  *maintenanceEvery,
			Retention: store.RetentionPolicy{LocationDays: *retentionDays},
			Clock:     clock.System{},
			Logger:    log,
		})
		if merr != nil {
			return fmt.Errorf("partition maintenance: %w", merr)
		}
		// Detached from the signal context so a shutdown cannot abort a
		// partition drop midway through its catalog update.
		go maint.Run(context.WithoutCancel(ctx))

		evs, serr := store.NewEventSink(store.EventSinkConfig{Store: st, Logger: log})
		if serr != nil {
			return fmt.Errorf("event sink: %w", serr)
		}
		// Detached from the signal context on purpose. The sinks must outlive
		// the shutdown signal, because srv.Shutdown then drains live
		// connections and those produce their final events; a sink already
		// stopped by SIGTERM would queue them for a writer that has exited.
		// Their lifetime is owned by Close, in the ordered teardown above.
		sinkCtx := context.WithoutCancel(ctx)
		evs.Start(sinkCtx)
		closers = append(closers, evs.Close)
		evSink = evs

		fds, ferr := store.NewFindingSink(store.FindingSinkConfig{Store: st, Logger: log})
		if ferr != nil {
			return fmt.Errorf("finding sink: %w", ferr)
		}
		fds.Start(sinkCtx)
		closers = append(closers, fds.Close)
		fdSink = fds
	}

	// The API is both the console's data source and an event sink. It is built
	// after the store so that credential disclosures through the packet
	// inspector can be written to the tamper-evident audit log; Audit is an
	// interface, so it must stay unset rather than be handed a nil *store.Store,
	// which would read as non-nil and panic on the first reveal.
	apiCfg := api.Config{
		Addr:                  *apiAddr,
		Logger:                log,
		Capture:               frames,
		Token:                 token,
		AllowCredentialReveal: *allowReveal,
	}
	if st != nil {
		apiCfg.Audit = st
	}
	apiSrv := api.NewServer(apiCfg, registry)

	// Sinks are assembled rather than chosen: the log and the API are always
	// present, and persistence and the bus are appended when configured. That
	// is what lets the same binary run as a laptop bring-up rig with no
	// dependencies at all and as a production node, without a second code path
	// through the hot ingest loop.
	// The log sinks are bounded and asynchronous like every other sink. They
	// used to write synchronously on the connection goroutine, one line per
	// event, in front of all the carefully bounded ones — so a wedged log
	// collector filled the pipe buffer and froze the read loop for every device
	// on the node, while /healthz went on returning 200. A telemetry line is
	// never worth stalling ingest for.
	events := multiSink{apiSrv}
	findings := multiFindings{apiSrv}
	if *logEvents {
		evLog := newAsyncEvents(logSink{log: log}, log)
		closers = append(closers, evLog.Close)
		events = append(events, evLog)

		fdLog := newAsyncFindings(logFindings{log: log}, log)
		closers = append(closers, fdLog.Close)
		findings = append(findings, fdLog)
	}
	if evSink != nil {
		events = append(events, evSink)
	}
	if fdSink != nil {
		findings = append(findings, fdSink)
	}

	b, err := openBus(ctx, log, *natsURL, node, *natsReplicas, *natsMaxBytes)
	if err != nil {
		return err
	}
	closers = append(closers, b.Drain)

	// Detached from the signal context for the same reason the archive and the
	// store sinks are: srv.Shutdown drains live connections after SIGTERM and
	// each one produces a disconnect event. A publisher bound to the signal
	// rejects every one of them — the whole fleet would appear permanently
	// connected to every downstream consumer after a routine restart.
	pub, err := bus.NewPublisher(context.WithoutCancel(ctx), b, bus.PublisherConfig{
		NodeID: node, TenantID: tenant, Logger: log,
	})
	if err != nil {
		return fmt.Errorf("bus publisher: %w", err)
	}
	// The publisher closes before the bus drains, so queued events reach the
	// broker rather than being abandoned in a queue the transport already left.
	closers = append(closers, pub.Close)
	events = append(events, pub)
	findings = append(findings, pub)

	// Only the handler sees a raw frame, so only the handler can hand one to the
	// archive and stamp the returned canonical.RawRef onto the events it
	// decodes. This file constructs, starts and flushes the archiver; that one
	// field is what connects the two.
	h := handler.New(handler.Config{
		Bootstrap:   bootstrap,
		Resolver:    resolver,
		Credentials: credentials,
		Events:      events,
		Findings:    findings,
		Capture:     frames,
		Archive:     arch,
		Profiles:    profileRecaller(st),
		Logger:      log,
		TenantID:    tenant,
	}, registry)

	// The command plane. A device's socket lives on exactly one node, so
	// commands are addressed to a node rather than to a device: this node
	// subscribes to its own subject and acts only on commands for sessions it
	// holds. Without this subscription the gateway can decode everything a
	// device says and answer nothing — live video, reboot, and every parameter
	// command are undeliverable.
	disp := dispatch.New(dispatch.Config{
		Clock:     clock.System{},
		Logger:    log,
		MediaHost: *mediaHost,
	}, registry)
	h.SetReplies(disp)

	sub, err := bus.NewSubscriber(b, bus.SubscriberConfig{TenantID: tenant, Logger: log})
	if err != nil {
		return fmt.Errorf("bus subscriber: %w", err)
	}
	cmdSub, err := sub.SubscribeCommands(context.WithoutCancel(ctx), node,
		func(cmdCtx context.Context, cmd canonical.Command) error {
			res, derr := disp.Send(cmdCtx, cmd)
			if derr != nil {
				// The device is not on this node, or it did not answer. Either
				// way the command is not retried here: redelivery would send it
				// again to a node that already declined.
				log.WarnContext(cmdCtx, "command not delivered",
					slog.String("device_id", string(cmd.DeviceID)),
					slog.String("kind", cmd.Kind.String()),
					slog.String("error", derr.Error()))
				return nil
			}
			log.InfoContext(cmdCtx, "command delivered",
				slog.String("device_id", string(cmd.DeviceID)),
				slog.String("kind", cmd.Kind.String()),
				slog.String("outcome", res.Outcome.String()),
				slog.Int("attempts", res.Attempts))
			return nil
		})
	if err != nil {
		return fmt.Errorf("subscribe to commands for node %s: %w", node, err)
	}
	closers = append(closers, func(context.Context) error { return cmdSub.Unsubscribe() })

	// Session rows are written by the connection goroutine because a session is
	// a fact about a socket, not about a device observation: canonical.Event
	// deliberately carries no session identifier, since that is a gateway
	// transport concept and putting it in the canonical model would leak the
	// transport through the protocol-agnostic seam that AIS-140 will reuse.
	var th transport.Handler = h
	if st != nil {
		th = &sessionRecorder{Handler: h, store: st, log: log, node: node, boot: bootToken()}
	}

	srv := transport.NewServer(transport.Config{Addr: *addr}, th, registry, log)

	// Expose the transport and handler counters through the API without the
	// api package needing to import either.
	apiSrv.SetStatsSource(func() map[string]int64 {
		ts, hs := srv.Stats(), h.Stats()
		// The archive's drop and write-error counters are exposed because
		// nothing else can report them: Archive never returns an error, so a
		// stalled object store is invisible without these two numbers.
		as := arch.Stats()
		out := map[string]int64{
			"archive_frames":       as.Accepted,
			"archive_dropped":      as.Dropped,
			"archive_segments":     as.Written,
			"archive_write_errors": as.WriteErrors,
			"active_connections":   ts.Active.Load(),
			"frames_in":            ts.FramesIn.Load(),
			"frames_out":           ts.FramesOut.Load(),
			"bytes_in":             ts.BytesIn.Load(),
			"bytes_out":            ts.BytesOut.Load(),
			"panics":               ts.Panics.Load(),
			"locations":            hs.Locations.Load(),
			"heartbeats":           hs.Heartbeats.Load(),
			"registrations":        hs.Registrations.Load(),
			"authentications":      hs.Authentications.Load(),
			"auth_failures":        hs.AuthFailures.Load(),
			"unknown_messages":     hs.UnknownMessage.Load(),
			"checksum_errors":      hs.ChecksumErrors.Load(),

			// Connections refused at the accept cap. The tcp_target_resets
			// runbook tells an operator to read this, and until now there was
			// nowhere to read it from: the reject path closes the socket
			// without logging, so a node at its ceiling looked identical to a
			// quiet one.
			"connections_rejected": ts.Rejected.Load(),

			// Subpackage reassembly. Fragments held and groups completed are
			// the normal path; dropped and errored mean a device sent a
			// message the platform never acted on, which is otherwise silent.
			"subpackage_fragments": hs.SubpackageFragments.Load(),
			"subpackage_completed": hs.SubpackageCompleted.Load(),
			"subpackage_dropped":   hs.SubpackageDropped.Load(),
			"subpackage_errors":    hs.SubpackageErrors.Load(),
		}

		// Persistence drop counters. Both sinks are deliberately non-blocking —
		// they drop rather than back-pressure into the socket read loop — so a
		// database that cannot keep up is silent by construction unless these
		// are read. A non-zero event drop means telemetry was lost; a non-zero
		// finding drop means the distinct-key cap was hit, so a new device
		// deviation may be going unrecorded precisely when a fleet is
		// misbehaving.
		if evSink != nil {
			es := evSink.Stats()
			out["store_events_accepted"] = es.Accepted
			out["store_events_dropped"] = es.Dropped
			out["store_flush_errors"] = es.FlushErrors
		}
		if fdSink != nil {
			fs := fdSink.Stats()
			out["store_findings_recorded"] = fs.Recorded
			out["store_findings_dropped"] = fs.Dropped
		}

		// Credential activity, when there is a durable store to report it.
		// Misses against mismatches is the split the auth_failure_spike
		// runbook asks an operator to make by hand: a miss is a device the
		// platform has never seen, a mismatch is one presenting the wrong
		// code. A fleet-wide store problem and one bad device look identical
		// without it.
		if creds, ok := credentials.(interface{ Stats() store.CredentialStats }); ok {
			cs := creds.Stats()
			out["credentials_issued"] = cs.Issued
			out["credentials_verified"] = cs.Verified
			out["credential_misses"] = cs.Misses
			out["credential_mismatches"] = cs.Mismatches
		}
		return out
	})

	// Readiness reports whether this node can usefully serve devices, which is
	// not the same question as whether the process is alive. Without it a
	// gateway whose database is unreachable keeps passing its health check and
	// keeps being handed new devices whose traffic it cannot record.
	apiSrv.SetReadiness(func(rctx context.Context) []api.Unready {
		var problems []api.Unready
		if st != nil {
			pingCtx, cancel := context.WithTimeout(rctx, readinessProbeTimeout)
			if perr := pool.Ping(pingCtx); perr != nil {
				problems = append(problems, api.Unready{
					Component: "database",
					Detail:    perr.Error(),
				})
			}
			cancel()
		}
		// The archive holds the bytes every event's RawRef points at, so a
		// node that cannot write it is producing references to nothing.
		if arch != nil {
			if as := arch.Stats(); as.WriteErrors > 0 {
				problems = append(problems, api.Unready{
					Component: "archive",
					Detail: fmt.Sprintf("%d segment uploads have failed; events reference bytes that were never stored",
						as.WriteErrors),
				})
			}
		}
		return problems
	})

	if *apiAddr != "" {
		go func() {
			if err := apiSrv.Serve(ctx); err != nil {
				log.ErrorContext(ctx, "api server stopped", slog.String("error", err.Error()))
			}
		}()
	}

	go reportStats(ctx, log, srv, h, registry, *statsEvery)

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ctx) }()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		log.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown: %w", err)
		}
		return nil
	}
}

// reportStats logs the counters that actually indicate gateway health.
//
// Connection count is the headline number, not CPU: the workload is tens of
// thousands of idle sockets, so CPU stays near zero while descriptors and
// per-connection memory are the real ceiling.
func reportStats(ctx context.Context, log *slog.Logger, srv *transport.Server, h *handler.Handler, reg *session.Registry, every time.Duration) {
	if every <= 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			ts, hs := srv.Stats(), h.Stats()
			log.InfoContext(ctx, "gateway stats",
				slog.Int64("active_connections", ts.Active.Load()),
				slog.Int64("bound_devices", reg.Count()),
				slog.Int64("takeovers", reg.Evictions()),
				slog.Int64("frames_in", ts.FramesIn.Load()),
				slog.Int64("frames_out", ts.FramesOut.Load()),
				slog.Int64("locations", hs.Locations.Load()),
				slog.Int64("heartbeats", hs.Heartbeats.Load()),
				slog.Int64("auth_failures", hs.AuthFailures.Load()),
				slog.Int64("unknown_messages", hs.UnknownMessage.Load()),
				slog.Int64("checksum_errors", hs.ChecksumErrors.Load()),
				slog.Int64("panics", ts.Panics.Load()))
		}
	}
}

// dirSource resolves profile inheritance against a directory.
type dirSource struct{ root string }

func (d dirSource) Open(name string) (io.ReadCloser, error) {
	p := filepath.Join(d.root, filepath.FromSlash(name)+".v1.yaml")
	f, err := os.Open(p) //nolint:gosec // operator-supplied profile directory
	if err != nil {
		return nil, fmt.Errorf("open profile %q: %w", name, err)
	}
	return f, nil
}

func loadProfile(src dirSource, name string) (*profile.Compiled, error) {
	rc, err := src.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	c, err := profile.LoadAndCompile(rc, src)
	if err != nil {
		return nil, fmt.Errorf("compile profile %q: %w", name, err)
	}
	return c, nil
}

// loadResolver compiles every profile in the tree except the baselines, which
// are templates rather than things a device binds to.
func loadResolver(src dirSource, root string, fallback *profile.Compiled) (*profile.Resolver, int, error) {
	var (
		authored []profile.Profile
		compiled []*profile.Compiled
	)

	err := filepath.Walk(root, func(path string, info os.FileInfo, werr error) error {
		if werr != nil {
			return werr
		}
		if info.IsDir() || !strings.HasSuffix(path, ".yaml") {
			return nil
		}
		if strings.Contains(filepath.ToSlash(path), "/baseline/") {
			return nil
		}

		f, oerr := os.Open(path) //nolint:gosec // operator-supplied profile directory
		if oerr != nil {
			return fmt.Errorf("open %q: %w", path, oerr)
		}
		defer func() { _ = f.Close() }()

		p, lerr := profile.Load(f)
		if lerr != nil {
			return fmt.Errorf("load %q: %w", path, lerr)
		}
		resolved := p
		if p.Extends != "" {
			if resolved, lerr = profile.Resolve(p, src); lerr != nil {
				return fmt.Errorf("resolve %q: %w", path, lerr)
			}
		}
		c, cerr := profile.Compile(resolved)
		if cerr != nil {
			return fmt.Errorf("compile %q: %w", path, cerr)
		}
		authored = append(authored, resolved)
		compiled = append(compiled, c)
		return nil
	})
	if err != nil {
		return nil, 0, fmt.Errorf("walk profile tree %q: %w", root, err)
	}

	r, err := profile.NewResolver(authored, compiled, fallback)
	if err != nil {
		return nil, 0, fmt.Errorf("build profile resolver: %w", err)
	}
	return r, len(compiled), nil
}

// logSink prints canonical events. It stands in for the event bus until the
// bus exists, and is what makes a bring-up rig useful on its own.
type logSink struct{ log *slog.Logger }

func (s logSink) Publish(ctx context.Context, ev canonical.Event) error {
	attrs := []any{
		slog.String("kind", ev.Kind.String()),
		slog.String("device_id", string(ev.DeviceID)),
	}
	if p := ev.Position; p != nil {
		attrs = append(attrs,
			slog.Float64("lat", p.Latitude),
			slog.Float64("lon", p.Longitude),
			slog.Float64("speed_kph", p.SpeedKPH),
			slog.Bool("fixed", p.Fixed),
			slog.String("occurred_at", ev.OccurredAt.Format(time.RFC3339)),
			slog.Duration("clock_skew", ev.ClockSkew))
	}
	if l := ev.Lifecycle; l != nil {
		attrs = append(attrs, slog.String("transition", l.Transition.String()))
	}
	for _, a := range ev.Alarms {
		attrs = append(attrs, slog.String("alarm", a.Kind.String()))
	}
	s.log.InfoContext(ctx, "event", attrs...)
	return nil
}

// logFindings prints protocol findings.
//
// These are the highest-value output of a bring-up rig: each one is something
// a device did that no profile explains, which is exactly what the packet-
// capture audit exists to collect.
type logFindings struct{ log *slog.Logger }

func (f logFindings) Record(ctx context.Context, deviceID, sessionID string, fi protocol.Finding) {
	f.log.WarnContext(ctx, "protocol finding",
		slog.String("device_id", deviceID),
		slog.String("session_id", sessionID),
		slog.String("key", fi.Key),
		slog.String("detail", fi.Detail),
		slog.Int("offset", fi.Offset))
}

func newLogger(level, format string) *slog.Logger {
	var lv slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lv = slog.LevelDebug
	case "warn":
		lv = slog.LevelWarn
	case "error":
		lv = slog.LevelError
	default:
		lv = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: lv}
	if strings.EqualFold(format, "json") {
		return slog.New(slog.NewJSONHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stdout, opts))
}

// multiSink fans a canonical event out to several sinks.
//
// The gateway publishes to the log and to the API at once during bring-up. A
// failing sink is reported but never stops the others: losing the console feed
// must not cost the operator their logs, and neither may stall a device
// connection goroutine.
type multiSink []handler.EventSink

// Publish implements [handler.EventSink].
func (m multiSink) Publish(ctx context.Context, ev canonical.Event) error {
	var firstErr error
	for _, s := range m {
		if err := s.Publish(ctx, ev); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// multiFindings fans a protocol finding out to several sinks.
type multiFindings []handler.FindingSink

// Record implements [handler.FindingSink].
func (m multiFindings) Record(ctx context.Context, deviceID, sessionID string, f protocol.Finding) {
	for _, s := range m {
		s.Record(ctx, deviceID, sessionID, f)
	}
}

// readinessProbeTimeout bounds one dependency check.
//
// Short, because a readiness probe that blocks is a readiness probe that fails:
// the load balancer's own timeout fires first and the node is pulled anyway,
// but with no explanation of which dependency was slow.
const readinessProbeTimeout = 2 * time.Second

// shutdownGrace bounds the whole teardown. It is deliberately longer than the
// sinks' own flush budgets so that a slow final database flush completes rather
// than being cut off by the outer deadline it is nested inside.
const shutdownGrace = 20 * time.Second

// sessionDBTimeout bounds one session row write.
//
// These run on the connection goroutine, so the timeout is what stops a
// struggling database from holding a device's accept or close path open. It is
// short because losing a session row is a reporting gap, while stalling the
// accept path during a reconnect storm delays every device on the node.
const sessionDBTimeout = 3 * time.Second

// resolveDSN returns the database DSN, preferring the named environment
// variable when one is given.
//
// A DSN carries the database password, and a flag value is not a private place
// to put one: it appears in the process argument list, in any container
// orchestrator's task definition, and in whatever logs that definition. Reading
// it from the environment lets a secret store inject it directly.
//
// The two flags are mutually exclusive rather than one falling back to the
// other, because a silent precedence rule is how an operator ends up connected
// to the wrong database while looking at the right configuration.
func resolveDSN(dsn, dsnEnv string) (string, error) {
	return resolveSecret("-dsn", dsn, "-dsn-env", dsnEnv)
}

// resolveSecret returns a secret supplied either directly or by naming an
// environment variable that holds it.
//
// Both the database DSN and the operator API token go through this, for the
// same reason: a flag value is not a private place to put a secret. It appears
// in the process argument list, in any container orchestrator's task
// definition, and in whatever logs that definition. Reading it from the
// environment lets a secret store inject it directly.
//
// The two forms are mutually exclusive rather than one falling back to the
// other, and a named variable that is missing or empty is an error rather than
// a silent empty value. A silent fallback is how an operator ends up running
// with no persistence, or with an unauthenticated API, while looking at
// configuration that says otherwise.
func resolveSecret(flagName, flagValue, envFlagName, envVar string) (string, error) {
	if envVar == "" {
		return flagValue, nil
	}
	if flagValue != "" {
		return "", fmt.Errorf("%s and %s are mutually exclusive; pass one", flagName, envFlagName)
	}
	v, ok := os.LookupEnv(envVar)
	if !ok {
		return "", fmt.Errorf("%s %q: environment variable is not set", envFlagName, envVar)
	}
	if v == "" {
		return "", fmt.Errorf("%s %q: environment variable is empty", envFlagName, envVar)
	}
	return v, nil
}

// nodeToken returns the node identifier, which must be usable as a single bus
// subject token.
//
// The default is the hostname, and hostnames routinely contain dots
// ("gw-1.eu-west-1.internal"; every macOS box is "something.local"). A dot is
// the subject separator, so an unsanitised hostname does not merely produce an
// odd subject — the publisher rejects it and the gateway exits at startup on a
// default configuration. Deriving a valid token is therefore part of reading
// the flag, not something each caller is left to remember.
//
// An explicitly supplied identifier is validated rather than rewritten: an
// operator who names a node has to be able to find that exact name in the bus,
// in session rows, and in command routing, so silently changing it would be
// worse than refusing it.
func nodeToken(supplied string) (string, error) {
	if supplied != "" {
		if err := bus.ValidateToken("node id", supplied); err != nil {
			return "", fmt.Errorf("-node-id %q: %w", supplied, err)
		}
		return supplied, nil
	}

	// A hostname that cannot be read, or that sanitises to something the bus
	// still rejects, is not a reason to refuse to start: the node simply gets a
	// generic name. Only an identifier the operator chose explicitly is worth
	// failing over, because only that one was meant to be findable.
	token := defaultNodeToken
	if host, err := os.Hostname(); err == nil && host != "" {
		if s := sanitiseToken(host); bus.ValidateToken("node id", s) == nil {
			token = s
		}
	}
	return token, nil
}

// sanitiseToken rewrites a string into the bus's subject-token alphabet.
func sanitiseToken(s string) string {
	b := []byte(s)
	for i := range b {
		switch {
		case b[i] >= 'a' && b[i] <= 'z', b[i] >= 'A' && b[i] <= 'Z',
			b[i] >= '0' && b[i] <= '9', b[i] == '-', b[i] == '_':
		default:
			b[i] = '-'
		}
	}
	if len(b) > maxNodeTokenLen {
		b = b[:maxNodeTokenLen]
	}
	return string(b)
}

// profileRecaller adapts the store to [handler.ProfileRecaller], or returns nil
// when there is no store.
//
// A typed nil would not do: the field is an interface, so handing it a nil
// *store.Store would read as non-nil and every recall would dereference it.
func profileRecaller(st *store.Store) handler.ProfileRecaller {
	if st == nil {
		return nil
	}
	return storeRecaller{st}
}

// storeRecaller recalls a device's last profile from the device table.
//
// This is the half of profile recall that survives a restart, and it is the
// half that matters: registration happens once in a device's life, so after the
// gateway restarts no device will ever send the manufacturer and model a
// profile is matched on again. Without a durable record the entire fleet would
// decode against the bootstrap profile forever.
type storeRecaller struct{ st *store.Store }

// ProfileFor implements [handler.ProfileRecaller].
func (r storeRecaller) ProfileFor(ctx context.Context, imei canonical.DeviceID) (string, error) {
	d, err := r.st.Device(ctx, imei)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			// A device with no record is not an error: it has simply never
			// been seen by a gateway that had persistence configured.
			return "", nil
		}
		return "", fmt.Errorf("recall profile for %s: %w", imei, err)
	}
	return d.ProfileID, nil
}

// defaultNodeToken names a node whose hostname is unusable.
const defaultNodeToken = "gateway"

// maxNodeTokenLen matches the bus's own subject-token limit.
const maxNodeTokenLen = 64

// bootToken returns a short random identifier for this process run.
func bootToken() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		// A boot token that is not unique costs session-row fidelity, not
		// correctness of anything a device sees, so fall back rather than
		// refuse to start a gateway over it.
		return "0000"
	}
	return hex.EncodeToString(b[:])
}

// openStore connects to Postgres, optionally migrates, and returns the store.
//
// It fails startup rather than degrading to memory when a DSN is configured:
// an operator who asked for persistence and silently got none would discover it
// only when the credential table turned out to be empty, which is exactly the
// unrecoverable case the store package exists to prevent.
func openStore(ctx context.Context, log *slog.Logger, dsn string, migrate bool, node string, tenant canonical.TenantID) (*store.Store, *pgxpool.Pool, error) {
	pool, err := store.OpenPool(ctx, store.PoolConfig{DSN: dsn})
	if err != nil {
		return nil, nil, fmt.Errorf("connect to postgres: %w", err)
	}

	if migrate {
		applied, merr := store.NewMigrator(pool, migrations.FS, clock.System{}, log).Migrate(ctx)
		if merr != nil {
			pool.Close()
			return nil, nil, fmt.Errorf("apply migrations: %w", merr)
		}
		log.InfoContext(ctx, "migrations applied", slog.Int("count", len(applied)))
	}

	st, err := store.New(store.Config{DB: pool, TenantID: tenant, NodeID: node, Logger: log})
	if err != nil {
		pool.Close()
		return nil, nil, fmt.Errorf("open store: %w", err)
	}

	// Partition creation and retention are scheduled work, not a one-shot at
	// boot: a single call here means the runway shrinks by a day for every day
	// the process stays up. See store.Maintainer, started in run().

	log.InfoContext(ctx, "persistence enabled", slog.String("node_id", node))
	return st, pool, nil
}

// archiveOptions carries the -archive-* flags, so that openArchive does not
// take five bare strings whose order is impossible to get right at the call
// site.
type archiveOptions struct{ dir, bucket, region, kmsKey, node string }

// openArchive builds the raw-frame archive, returning nil when archiving is off.
//
// The two destination flags are mutually exclusive rather than one falling back
// to the other, for exactly the reason -dsn and -dsn-env are: a silent
// precedence rule is how an operator ends up writing device credentials to a
// laptop's disk while looking at a configuration that names a bucket.
//
// A configured destination that cannot be opened fails startup rather than
// degrading to no archive. An operator who asked for frame retention and
// silently got none discovers it during the incident the capture was meant to
// explain, which is the moment it cannot be fixed retroactively.
func openArchive(ctx context.Context, log *slog.Logger, o archiveOptions) (*archive.Archiver, error) {
	var sink objstore.Sink

	switch {
	case o.dir != "" && o.bucket != "":
		return nil, errors.New("-archive-dir and -archive-bucket are mutually exclusive; pass one")

	case o.dir != "":
		s, err := objstore.NewDirSink(o.dir)
		if err != nil {
			return nil, fmt.Errorf("open frame archive: %w", err)
		}
		log.InfoContext(ctx, "archiving raw frames to disk",
			slog.String("dir", s.Root()),
			slog.String("warning", "archived frames carry device authentication codes in cleartext"))
		sink = s

	case o.bucket != "":
		client, err := objstore.LoadS3Client(ctx, o.region)
		if err != nil {
			return nil, fmt.Errorf("open frame archive: %w", err)
		}
		s, err := objstore.NewS3Sink(objstore.S3Config{
			Client:   client,
			Bucket:   o.bucket,
			KMSKeyID: o.kmsKey,
		})
		if err != nil {
			return nil, fmt.Errorf("open frame archive: %w", err)
		}
		log.InfoContext(ctx, "archiving raw frames to s3",
			slog.String("bucket", o.bucket),
			slog.Bool("sse_kms", o.kmsKey != ""),
			slog.String("warning", "archived frames carry device authentication codes in cleartext"))
		sink = s

	default:
		log.WarnContext(ctx, "running without a raw frame archive",
			slog.String("impact", "events carry no frame reference and captured traffic cannot be replayed"))
		return nil, nil
	}

	a, err := archive.New(archive.Config{Sink: sink, Logger: log, NodeID: o.node})
	if err != nil {
		return nil, fmt.Errorf("frame archive: %w", err)
	}
	return a, nil
}

// openBus returns the event bus, in-process when no broker is configured.
//
// MemoryBus is not a stub: it is the supported single-process mode, so a
// bring-up rig behaves the same way a production node does, minus the fan-out
// to other processes.
func openBus(ctx context.Context, log *slog.Logger, url, node string, replicas int, maxBytes int64) (bus.Bus, error) {
	if url == "" {
		log.InfoContext(ctx, "using in-process event bus")
		return bus.NewMemoryBus(bus.MemoryConfig{}), nil
	}
	// Replication is set explicitly because the library default is one, and a
	// single-replica stream on a three-node cluster lives entirely on one node:
	// the cluster costs three times as much and survives exactly as much as one
	// server. The size cap matters for the same class of reason — an unbounded
	// stream fills its volume and then stops accepting, which on this platform
	// means events stop flowing while everything still reports healthy.
	b, err := bus.Connect(ctx, bus.NATSConfig{
		URL:            url,
		Name:           node,
		Logger:         log,
		StreamReplicas: replicas,
		StreamMaxBytes: maxBytes,
	})
	if err != nil {
		return nil, fmt.Errorf("connect to nats %q: %w", url, err)
	}
	log.InfoContext(ctx, "connected to nats", slog.String("url", url))
	return b, nil
}

// closeReason renders a connection's end for the session row. A nil reason is
// a clean end-of-file, not a missing value.
func closeReason(err error) string {
	if err == nil {
		return "eof"
	}
	return err.Error()
}

// sessionRecorder writes a session row for each connection, delegating
// everything else to the wrapped handler.
type sessionRecorder struct {
	transport.Handler
	store *store.Store
	log   *slog.Logger
	node  string
	boot  string
}

// rowID namespaces a transport session identifier so that it is unique in the
// database.
//
// The transport numbers sessions "s1", "s2", ... from zero on every start, but
// session.id is a primary key that outlives the process. Without a per-node,
// per-boot prefix the first connection after a restart collides with the first
// connection of the previous run, and the write either fails or overwrites a
// closed session's history with a live one.
func (r *sessionRecorder) rowID(id string) string {
	return r.node + "-" + r.boot + "-" + id
}

// OnConnect implements [transport.Handler].
func (r *sessionRecorder) OnConnect(ctx context.Context, s *session.Session) {
	r.Handler.OnConnect(ctx, s)

	writeCtx, cancel := context.WithTimeout(ctx, sessionDBTimeout)
	defer cancel()

	if err := r.store.RecordSession(writeCtx, store.SessionRecord{
		ID:         r.rowID(s.ID),
		NodeID:     r.node,
		RemoteAddr: s.Remote.String(),
	}); err != nil {
		r.log.WarnContext(ctx, "record session", slog.String("session_id", s.ID), slog.String("error", err.Error()))
	}
}

// OnDisconnect implements [transport.Handler].
func (r *sessionRecorder) OnDisconnect(ctx context.Context, s *session.Session, reason error) {
	r.Handler.OnDisconnect(ctx, s, reason)

	// The connection context is already cancelled by the time the transport
	// runs its teardown, so the write is detached from it. Inheriting it would
	// mean every session row in the database was left permanently open.
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sessionDBTimeout)
	defer cancel()

	// Re-record before ending. Neither the device identity nor the bound
	// profile is known when the socket is accepted, and RecordSession upserts
	// exactly those two columns, so this is what turns an anonymous row into an
	// attributable one. Without it every session row would name no device.
	rec := store.SessionRecord{ID: r.rowID(s.ID), NodeID: r.node, RemoteAddr: s.Remote.String(), IMEI: s.DeviceID()}
	if p := s.Profile(); p != nil {
		rec.ProfileVersion = fmt.Sprintf("%s@%d", p.ID, p.Version)
	}
	if err := r.store.RecordSession(writeCtx, rec); err != nil {
		r.log.WarnContext(writeCtx, "attribute session", slog.String("session_id", s.ID), slog.String("error", err.Error()))
	}

	if err := r.store.EndSession(writeCtx, r.rowID(s.ID), time.Now().UTC(), closeReason(reason)); err != nil {
		r.log.WarnContext(writeCtx, "end session", slog.String("session_id", s.ID), slog.String("error", err.Error()))
	}
}

// asyncLogDepth bounds each log sink's queue.
//
// Small on purpose. This is a human-readable trace, not a durable record — if
// it is this far behind, the useful thing is to say how much was missed and
// carry on, not to hold the fleet's ingest hostage waiting for a log collector.
const asyncLogDepth = 4096

// asyncEvents makes an event sink non-blocking.
//
// The sinks that matter — the store, the bus, the archive — all bound their
// queues and drop-and-count, precisely so that a slow dependency cannot reach
// back into the socket read loop. The log sink did not, and it sat in front of
// all of them: a stalled stdout reader blocked the connection goroutine inside
// write(2) after one pipe buffer, freezing ingest for every device on the node
// while the health endpoint kept answering 200.
type asyncEvents struct {
	next handler.EventSink
	log  *slog.Logger

	queue   chan canonical.Event
	done    chan struct{}
	stop    chan struct{}
	once    sync.Once
	dropped atomic.Int64
}

func newAsyncEvents(next handler.EventSink, log *slog.Logger) *asyncEvents {
	a := &asyncEvents{
		next:  next,
		log:   log,
		queue: make(chan canonical.Event, asyncLogDepth),
		done:  make(chan struct{}),
		stop:  make(chan struct{}),
	}
	go a.run()
	return a
}

func (a *asyncEvents) run() {
	defer close(a.done)
	for {
		select {
		case <-a.stop:
			return
		case ev := <-a.queue:
			if err := a.next.Publish(context.Background(), ev); err != nil {
				a.log.Warn("event log sink failed", slog.String("error", err.Error()))
			}
		}
	}
}

// Publish implements [handler.EventSink]. It never blocks and never fails.
func (a *asyncEvents) Publish(_ context.Context, ev canonical.Event) error {
	select {
	case a.queue <- ev:
	default:
		a.dropped.Add(1)
	}
	return nil
}

// Close drains what is queued and reports what was lost.
func (a *asyncEvents) Close(context.Context) error {
	a.once.Do(func() { close(a.stop) })
	<-a.done
	if n := a.dropped.Load(); n > 0 {
		a.log.Warn("event log fell behind and dropped lines",
			slog.Int64("dropped", n),
			slog.String("impact", "only the human-readable trace was lost; stored and published events are unaffected"))
	}
	return nil
}

// asyncFindings is [asyncEvents] for the finding sink, which had the same
// problem for the same reason: one synchronous WARN per finding occurrence, on
// the connection goroutine.
type asyncFindings struct {
	next handler.FindingSink
	log  *slog.Logger

	queue   chan recordedFinding
	done    chan struct{}
	stop    chan struct{}
	once    sync.Once
	dropped atomic.Int64
}

// recordedFinding carries a finding through the queue with its attribution.
type recordedFinding struct {
	deviceID  string
	sessionID string
	finding   protocol.Finding
}

func newAsyncFindings(next handler.FindingSink, log *slog.Logger) *asyncFindings {
	a := &asyncFindings{
		next:  next,
		log:   log,
		queue: make(chan recordedFinding, asyncLogDepth),
		done:  make(chan struct{}),
		stop:  make(chan struct{}),
	}
	go a.run()
	return a
}

func (a *asyncFindings) run() {
	defer close(a.done)
	for {
		select {
		case <-a.stop:
			return
		case f := <-a.queue:
			a.next.Record(context.Background(), f.deviceID, f.sessionID, f.finding)
		}
	}
}

// Record implements [handler.FindingSink]. It never blocks.
func (a *asyncFindings) Record(_ context.Context, deviceID, sessionID string, f protocol.Finding) {
	select {
	case a.queue <- recordedFinding{deviceID: deviceID, sessionID: sessionID, finding: f}:
	default:
		a.dropped.Add(1)
	}
}

// Close drains what is queued and reports what was lost.
func (a *asyncFindings) Close(context.Context) error {
	a.once.Do(func() { close(a.stop) })
	<-a.done
	if n := a.dropped.Load(); n > 0 {
		a.log.Warn("finding log fell behind and dropped lines",
			slog.Int64("dropped", n),
			slog.String("impact", "only the human-readable trace was lost; stored findings are unaffected"))
	}
	return nil
}
