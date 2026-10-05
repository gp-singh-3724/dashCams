package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-runtime/clock"
)

// DefaultTenantID is stamped on writes when no tenant is configured. It
// matches the row seeded by migration 0001.
const DefaultTenantID canonical.TenantID = "default"

// Stored label values. They are constants rather than literals because they
// are persisted: a query, a dashboard and a retention policy all match on
// these strings, so a typo in one call site is a silently empty report.
const (
	// ActorGateway attributes an audit row to the platform rather than to a
	// human operator.
	ActorGateway = "gateway"
	// ActionCredentialIssue is the audit action for issuing a credential.
	ActionCredentialIssue = "credential.issue" //nolint:gosec // G101: an audit action name, not a credential
	// ActionCredentialRevoke is the audit action for revoking one.
	ActionCredentialRevoke = "credential.revoke" //nolint:gosec // G101: an audit action name, not a credential

	// StateUnknown is a device the platform has seen but cannot classify.
	StateUnknown = "unknown"
	// StateConnected is a device with an open socket and no identity yet.
	StateConnected = "connected"
	// StateRegistered is a device that has been issued a credential.
	StateRegistered = "registered"
	// StateAuthenticated is a device whose credential has been accepted.
	StateAuthenticated = "authenticated"
	// StateAuthRejected is a device that presented a credential and was
	// refused, which is the state worth alerting on.
	StateAuthRejected = "auth_rejected"
	// StateOffline is a device whose session ended.
	StateOffline = "offline"
	// StateLoggedOut is a device that deregistered deliberately.
	StateLoggedOut = "logged_out"

	// LabelUnspecified is the stored form of every enum's zero value.
	LabelUnspecified = "unspecified"
)

// Config configures a [Store].
type Config struct {
	// DB is the connection pool. Required.
	DB DB
	// TenantID scopes every write. Empty means [DefaultTenantID].
	TenantID canonical.TenantID
	// NodeID identifies this gateway instance on session rows, so that a
	// device's socket can be located in a multi-node deployment.
	NodeID string
	// Clock supplies time. Nil means the system clock.
	Clock clock.Clock
	// Logger is used for write failures the caller cannot see, such as those
	// inside a background flush. Nil means [slog.Default].
	Logger *slog.Logger
}

// Store is the gateway's durable state.
//
// It is safe for concurrent use: it holds no mutable state of its own, and
// pgxpool is itself concurrency-safe.
type Store struct {
	db     DB
	tenant canonical.TenantID
	node   string
	clk    clock.Clock
	log    *slog.Logger
}

// New returns a Store over cfg.DB.
func New(cfg Config) (*Store, error) {
	if cfg.DB == nil {
		return nil, fmt.Errorf("%w: nil DB", ErrInvalidArgument)
	}
	if cfg.TenantID == "" {
		cfg.TenantID = DefaultTenantID
	}
	if cfg.Clock == nil {
		cfg.Clock = clock.System{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Store{
		db:     cfg.DB,
		tenant: cfg.TenantID,
		node:   cfg.NodeID,
		clk:    cfg.Clock,
		log:    cfg.Logger,
	}, nil
}

// TenantID returns the tenant every write is stamped with.
func (s *Store) TenantID() canonical.TenantID { return s.tenant }

// NodeID returns the gateway instance identifier recorded on sessions.
func (s *Store) NodeID() string { return s.node }

// DB returns the underlying connection seam, for callers that need a
// statement this package does not model.
func (s *Store) DB() DB { return s.db }

// --------------------------------------------------------------------------
// device
// --------------------------------------------------------------------------

// Device is the durable record of a device.
type Device struct {
	// IMEI is the 15-digit identifier and the primary key. The requirement
	// documents call it the sole identifier in the ecosystem.
	IMEI canonical.DeviceID
	// Variant is the model family, rendered from [canonical.Variant].
	Variant string
	// ProfileID and ProfileVersion record which device profile decoded this
	// device's traffic, so stored events can be re-interpreted when a profile
	// is corrected.
	ProfileID      string
	ProfileVersion string
	// ICCID and MSISDN are reported SIM attributes, never identifiers: a SIM
	// swap must not create a second device.
	ICCID    string
	MSISDN   string
	Firmware string
	// FirstSeen is preserved across upserts; only LastSeen advances.
	FirstSeen time.Time
	LastSeen  time.Time
	// State is a coarse operational label: "registered", "authenticated",
	// "offline".
	State string
}

const upsertDeviceSQL = `
INSERT INTO device (imei, tenant_id, variant, profile_id, profile_version,
                    iccid, msisdn, firmware, first_seen, last_seen, state)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
ON CONFLICT (imei) DO UPDATE SET
    tenant_id       = EXCLUDED.tenant_id,
    variant         = CASE WHEN EXCLUDED.variant <> '' AND EXCLUDED.variant <> 'unspecified'
                           THEN EXCLUDED.variant ELSE device.variant END,
    profile_id      = CASE WHEN EXCLUDED.profile_id <> '' THEN EXCLUDED.profile_id ELSE device.profile_id END,
    profile_version = CASE WHEN EXCLUDED.profile_version <> '' THEN EXCLUDED.profile_version ELSE device.profile_version END,
    iccid           = COALESCE(EXCLUDED.iccid, device.iccid),
    msisdn          = COALESCE(EXCLUDED.msisdn, device.msisdn),
    firmware        = COALESCE(EXCLUDED.firmware, device.firmware),
    -- first_seen is never moved forward: it is the device's birth date in the
    -- fleet and a later upsert must not overwrite it with "now".
    first_seen      = LEAST(device.first_seen, EXCLUDED.first_seen),
    last_seen       = GREATEST(device.last_seen, EXCLUDED.last_seen),
    state           = EXCLUDED.state`

// UpsertDevice inserts or refreshes a device row.
//
// It is idempotent and safe to call on every authentication. first_seen is
// only ever moved backwards and last_seen only forwards, so out-of-order
// writes — which happen whenever two gateway nodes see the same device during
// a takeover — cannot corrupt either.
func (s *Store) UpsertDevice(ctx context.Context, d Device) error {
	if !d.IMEI.Valid() {
		return fmt.Errorf("%w: imei %q", ErrInvalidArgument, string(d.IMEI))
	}
	if d.LastSeen.IsZero() {
		d.LastSeen = s.clk.Now().UTC()
	}
	if d.FirstSeen.IsZero() {
		d.FirstSeen = d.LastSeen
	}
	if d.Variant == "" {
		d.Variant = canonical.VariantUnspecified.String()
	}
	if d.State == "" {
		d.State = StateUnknown
	}
	_, err := s.db.Exec(ctx, upsertDeviceSQL,
		string(d.IMEI), string(s.tenant), d.Variant, d.ProfileID, d.ProfileVersion,
		nullString(d.ICCID), nullString(d.MSISDN), nullString(d.Firmware),
		d.FirstSeen.UTC(), d.LastSeen.UTC(), d.State)
	if err != nil {
		return fmt.Errorf("store: upsert device %s: %w", string(d.IMEI), err)
	}
	return nil
}

// touchDeviceSQL folds a flush's per-device summary into the device row.
//
// profile_id is written here, not only by UpsertDevice, because this is the
// path the live ingest actually takes — and it is the column a returning device
// is rebound from. A device sends the manufacturer and model a profile is
// matched on exactly once in its life, so if this row does not remember the
// answer, nothing after the next restart can: the whole fleet decodes against
// the bootstrap profile forever. It is preserved rather than overwritten when
// the batch carries no profile, so a frame decoded before identification cannot
// erase what registration already established.
const touchDeviceSQL = `
INSERT INTO device (imei, tenant_id, first_seen, last_seen, state, profile_id)
VALUES ($1, $2, $3, $3, COALESCE($4, 'unknown'), COALESCE($5, ''))
ON CONFLICT (imei) DO UPDATE SET
    last_seen  = GREATEST(device.last_seen, EXCLUDED.last_seen),
    state      = COALESCE($4, device.state),
    profile_id = CASE WHEN COALESCE($5, '') <> '' THEN $5 ELSE device.profile_id END`

// TouchDevices advances last_seen, and optionally state, for a set of devices.
//
// The event sink folds a whole flush into one entry per device before calling
// this, so a batch of five hundred position reports from one vehicle is a
// single statement rather than five hundred. Without that folding, keeping
// last_seen current would cost as many writes as ingest itself, on the one
// table every console query touches.
func (s *Store) TouchDevices(ctx context.Context, seen map[canonical.DeviceID]DeviceSeen) error {
	if len(seen) == 0 {
		return nil
	}
	b := &pgx.Batch{}
	n := 0
	for imei, d := range seen {
		if !imei.Valid() || d.LastSeen.IsZero() {
			continue
		}
		b.Queue(touchDeviceSQL, string(imei), string(s.tenant), d.LastSeen.UTC(),
			nullString(d.State), nullString(d.ProfileID))
		n++
	}
	if n == 0 {
		return nil
	}
	_, err := s.runBatch(ctx, b, n, "touch devices")
	return err
}

// --------------------------------------------------------------------------
// session
// --------------------------------------------------------------------------

// SessionRecord is one device connection.
type SessionRecord struct {
	// ID is unique per connection, not per device.
	ID string
	// IMEI may be empty: a session exists from the moment the socket is
	// accepted, which is well before any identity is trusted.
	IMEI           canonical.DeviceID
	NodeID         string
	RemoteAddr     string
	ProfileVersion string
	StartedAt      time.Time
}

const recordSessionSQL = `
INSERT INTO session (id, tenant_id, imei, node_id, remote_addr, profile_version, started_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (id) DO UPDATE SET
    imei            = CASE WHEN EXCLUDED.imei <> '' THEN EXCLUDED.imei ELSE session.imei END,
    profile_version = CASE WHEN EXCLUDED.profile_version <> '' THEN EXCLUDED.profile_version ELSE session.profile_version END`

// RecordSession opens a session row.
//
// It upserts rather than inserts because the row is written when the socket is
// accepted and updated when the device authenticates: the identity is not
// known at the point the connection exists, and waiting for authentication
// before recording anything would make an unauthenticated flood invisible.
func (s *Store) RecordSession(ctx context.Context, r SessionRecord) error {
	if r.ID == "" {
		return fmt.Errorf("%w: empty session id", ErrInvalidArgument)
	}
	if r.StartedAt.IsZero() {
		r.StartedAt = s.clk.Now().UTC()
	}
	node := r.NodeID
	if node == "" {
		node = s.node
	}
	_, err := s.db.Exec(ctx, recordSessionSQL,
		r.ID, string(s.tenant), string(r.IMEI), node, r.RemoteAddr,
		r.ProfileVersion, r.StartedAt.UTC())
	if err != nil {
		return fmt.Errorf("store: record session %s: %w", r.ID, err)
	}
	return nil
}

const endSessionSQL = `
UPDATE session SET ended_at = $2, close_reason = $3
WHERE id = $1 AND ended_at IS NULL`

// EndSession closes a session row.
//
// The ended_at IS NULL guard makes it idempotent: a session closed by the
// reaper and then again by the connection goroutine keeps the first, truthful
// close reason rather than the second, generic one.
func (s *Store) EndSession(ctx context.Context, id string, endedAt time.Time, reason string) error {
	if id == "" {
		return fmt.Errorf("%w: empty session id", ErrInvalidArgument)
	}
	if endedAt.IsZero() {
		endedAt = s.clk.Now().UTC()
	}
	if _, err := s.db.Exec(ctx, endSessionSQL, id, endedAt.UTC(), nullString(reason)); err != nil {
		return fmt.Errorf("store: end session %s: %w", id, err)
	}
	return nil
}

// --------------------------------------------------------------------------
// location
// --------------------------------------------------------------------------

// LocationRow is one position report ready for insertion.
type LocationRow struct {
	// EventID is derived from (tenant, imei, ts, sequence) rather than random,
	// so a retransmitted report lands on the same row instead of duplicating
	// the track. See [DeriveEventID].
	EventID     string
	IMEI        canonical.DeviceID
	TS          time.Time
	ReceivedAt  time.Time
	ClockSkewMS int64
	// HasFix distinguishes "no coordinates at all" from "coordinates at
	// 0,0". Without it every device that has never had a fix appears to be
	// parked in the Gulf of Guinea.
	HasFix     bool
	Latitude   float64
	Longitude  float64
	SpeedKPH   float64
	Heading    int16
	AltitudeM  int32
	Fixed      bool
	AlarmBits  int64
	StatusBits int64
	Extras     map[string]string
	ProfileID  string
}

const insertLocationSQL = `
INSERT INTO location (event_id, tenant_id, imei, ts, received_at, clock_skew_ms,
                      geom, speed_kph, heading, altitude_m, fixed,
                      alarm_bits, status_bits, extras, profile_id)
VALUES ($1, $2, $3, $4, $5, $6,
        CASE WHEN $7::boolean
             THEN ST_SetSRID(ST_MakePoint($8::double precision, $9::double precision), 4326)::geography
             ELSE NULL END,
        $10, $11, $12, $13, $14, $15, $16::jsonb, $17)
ON CONFLICT (event_id, ts) DO NOTHING`

// InsertLocations writes a batch of position reports and returns how many rows
// were newly stored.
//
// The batch is pipelined: every statement goes out in one round trip, so the
// cost of a 500-row flush is one network latency rather than 500. Duplicates
// are absorbed by ON CONFLICT DO NOTHING, which is the reason this is a batch
// of INSERTs rather than a CopyFrom — a device retransmitting after a lost
// acknowledgement is routine, and with CopyFrom one duplicate would abort the
// flush and discard several hundred good rows with it.
func (s *Store) InsertLocations(ctx context.Context, rows []LocationRow) (inserted int, err error) {
	if len(rows) == 0 {
		return 0, nil
	}
	b := &pgx.Batch{}
	for i := range rows {
		r := &rows[i]
		extras, merr := marshalExtras(r.Extras)
		if merr != nil {
			return 0, merr
		}
		b.Queue(insertLocationSQL,
			r.EventID, string(s.tenant), string(r.IMEI), r.TS.UTC(), r.ReceivedAt.UTC(),
			r.ClockSkewMS, r.HasFix, r.Longitude, r.Latitude,
			r.SpeedKPH, r.Heading, r.AltitudeM, r.Fixed,
			r.AlarmBits, r.StatusBits, extras, r.ProfileID)
	}
	return s.runBatch(ctx, b, len(rows), "insert locations")
}

// --------------------------------------------------------------------------
// alarm
// --------------------------------------------------------------------------

// AlarmRow is one alarm condition ready for insertion.
type AlarmRow struct {
	EventID  string
	IMEI     canonical.DeviceID
	TS       time.Time
	Kind     string
	Severity string
	Source   string
	RawWord  int64
	// RawBit is -1 when the alarm did not come from a bit position. It is part
	// of the primary key, so it must never be null.
	RawBit int16
	Active bool
}

const insertAlarmSQL = `
INSERT INTO alarm (event_id, tenant_id, imei, ts, kind, severity, source, raw_word, raw_bit, active)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
ON CONFLICT (event_id, kind, raw_bit) DO NOTHING`

// InsertAlarms writes a batch of alarms and returns how many were new.
//
// JT/T 808 alarm bits are level-triggered: the bit stays set for as long as the
// condition holds, so the same alarm arrives on every position report until it
// clears. The conflict clause is what stops one sustained low-voltage
// condition from becoming a thousand identical incident rows; edge detection
// on top of that belongs in the alarm processor, not here.
func (s *Store) InsertAlarms(ctx context.Context, rows []AlarmRow) (inserted int, err error) {
	if len(rows) == 0 {
		return 0, nil
	}
	b := &pgx.Batch{}
	for i := range rows {
		r := &rows[i]
		b.Queue(insertAlarmSQL,
			r.EventID, string(s.tenant), string(r.IMEI), r.TS.UTC(),
			r.Kind, r.Severity, r.Source, r.RawWord, r.RawBit, r.Active)
	}
	return s.runBatch(ctx, b, len(rows), "insert alarms")
}

const acknowledgeAlarmSQL = `
UPDATE alarm SET acknowledged_at = $3, acknowledged_by = $4
WHERE event_id = $1 AND kind = $2 AND acknowledged_at IS NULL`

// AcknowledgeAlarm marks an alarm handled by an operator.
//
// The acknowledged_at IS NULL guard preserves the first acknowledgement: who
// saw an incident first is the fact an investigation needs, not who clicked
// last.
func (s *Store) AcknowledgeAlarm(ctx context.Context, eventID, kind, by string, at time.Time) error {
	if eventID == "" || kind == "" {
		return fmt.Errorf("%w: event id and kind are required", ErrInvalidArgument)
	}
	if at.IsZero() {
		at = s.clk.Now().UTC()
	}
	tag, err := s.db.Exec(ctx, acknowledgeAlarmSQL, eventID, kind, at.UTC(), by)
	if err != nil {
		return fmt.Errorf("store: acknowledge alarm %s/%s: %w", eventID, kind, err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: alarm %s/%s", ErrNotFound, eventID, kind)
	}
	return nil
}

// --------------------------------------------------------------------------
// protocol findings
// --------------------------------------------------------------------------

// FindingRow is an aggregated protocol finding.
type FindingRow struct {
	// IMEI may be empty. A checksum failure or an ambiguous header has no
	// trusted identity behind it, and those are exactly the findings worth
	// keeping.
	IMEI      string
	SessionID string
	Kind      string
	// Key groups identical findings for counting, for example "msgid:0x8F01".
	Key       string
	Detail    string
	FirstSeen time.Time
	LastSeen  time.Time
	// Count is how many occurrences this row represents. The sink coalesces in
	// memory before flushing, so a burst of ten thousand becomes one statement
	// adding ten thousand.
	Count int64
}

const upsertFindingSQL = `
INSERT INTO protocol_finding (tenant_id, imei, session_id, kind, "key", detail,
                              first_seen, last_seen, "count")
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (tenant_id, imei, "key") DO UPDATE SET
    "count"    = protocol_finding."count" + EXCLUDED."count",
    last_seen  = GREATEST(protocol_finding.last_seen, EXCLUDED.last_seen),
    first_seen = LEAST(protocol_finding.first_seen, EXCLUDED.first_seen),
    -- The newest detail wins: an unknown TLV's byte length is more useful
    -- fresh than stale, and the aggregate count carries the history.
    detail     = EXCLUDED.detail,
    session_id = EXCLUDED.session_id`

// UpsertFinding records one finding occurrence, incrementing an existing row.
//
// A finding seen ten thousand times must be one row with count = 10000. The
// whole purpose of the finding table is to surface "this vendor sends an
// undocumented TLV" as a single item of work; a table that grows with traffic
// volume buries it.
func (s *Store) UpsertFinding(ctx context.Context, f FindingRow) error {
	_, err := s.UpsertFindings(ctx, []FindingRow{f})
	return err
}

// UpsertFindings records a coalesced batch of findings.
func (s *Store) UpsertFindings(ctx context.Context, rows []FindingRow) (affected int, err error) {
	if len(rows) == 0 {
		return 0, nil
	}
	now := s.clk.Now().UTC()
	b := &pgx.Batch{}
	for i := range rows {
		r := rows[i]
		if r.Key == "" {
			return 0, fmt.Errorf("%w: finding key is required", ErrInvalidArgument)
		}
		if r.Count <= 0 {
			r.Count = 1
		}
		if r.FirstSeen.IsZero() {
			r.FirstSeen = now
		}
		if r.LastSeen.IsZero() {
			r.LastSeen = r.FirstSeen
		}
		b.Queue(upsertFindingSQL,
			string(s.tenant), r.IMEI, r.SessionID, r.Kind, r.Key, r.Detail,
			r.FirstSeen.UTC(), r.LastSeen.UTC(), r.Count)
	}
	return s.runBatch(ctx, b, len(rows), "upsert findings")
}

// Partition maintenance and retention live in partition.go, retention.go and
// maintenance.go.

// --------------------------------------------------------------------------
// helpers
// --------------------------------------------------------------------------

// runBatch sends b, drains every result, and reports the rows affected.
//
// Draining matters: pgx pipelines the batch, and abandoning results without
// reading them leaves the connection in an unusable state that only shows up
// as a confusing error on the next unrelated query.
func (s *Store) runBatch(ctx context.Context, b *pgx.Batch, n int, what string) (affected int, err error) {
	br := s.db.SendBatch(ctx, b)
	defer func() {
		if cerr := br.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("store: %s: close batch: %w", what, cerr)
			affected = 0
		}
	}()

	for i := range n {
		tag, xerr := br.Exec()
		if xerr != nil {
			return 0, fmt.Errorf("store: %s: statement %d: %w", what, i, xerr)
		}
		affected += int(tag.RowsAffected())
	}
	return affected, nil
}

// marshalExtras renders profile-named TLV values as jsonb, or NULL when empty.
func marshalExtras(m map[string]string) (any, error) {
	if len(m) == 0 {
		return nil, nil
	}
	buf, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("store: encode extras: %w", err)
	}
	return string(buf), nil
}

// nullString maps the empty string to SQL NULL, so that "not reported" and
// "reported as empty" stay distinguishable in the database.
func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// DeriveEventID returns the deterministic identifier for an event.
//
// It is a hash of the facts that make an event unique — tenant, device, kind,
// device timestamp and protocol serial number — rendered as a UUID. Derivation
// rather than randomness is what makes ingest idempotent: JT/T 808 devices
// retransmit when an acknowledgement is lost, and a random id would turn every
// retransmission into a duplicate point on the vehicle's track.
//
// The result is a valid RFC 9562 version 8 (custom) UUID, so it stores in a
// uuid column and sorts and indexes like any other.
func DeriveEventID(tenant canonical.TenantID, imei canonical.DeviceID, kind canonical.EventKind, ts time.Time, seq uint16) string {
	var sb strings.Builder
	sb.WriteString(string(tenant))
	sb.WriteByte('|')
	sb.WriteString(string(imei))
	sb.WriteByte('|')
	sb.WriteString(strconv.Itoa(int(kind)))
	sb.WriteByte('|')
	sb.WriteString(strconv.FormatInt(ts.UTC().UnixNano(), 10))
	sb.WriteByte('|')
	sb.WriteString(strconv.Itoa(int(seq)))

	sum := sha256.Sum256([]byte(sb.String()))
	var u [16]byte
	copy(u[:], sum[:16])
	u[6] = (u[6] & 0x0f) | 0x80 // version 8: custom
	u[8] = (u[8] & 0x3f) | 0x80 // RFC 9562 variant

	h := hex.EncodeToString(u[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
