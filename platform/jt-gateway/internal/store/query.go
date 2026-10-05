package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/dashcams/platform/jt-protocol/canonical"
)

// defaultPageLimit bounds a query that did not ask for a bound. Every read in
// this package is limited: an unbounded SELECT against the location table is a
// query that works in development and takes the database down in production.
const defaultPageLimit = 100

// maxPageLimit caps what a caller may ask for.
const maxPageLimit = 10000

func clampLimit(limit int) int {
	if limit <= 0 {
		return defaultPageLimit
	}
	if limit > maxPageLimit {
		return maxPageLimit
	}
	return limit
}

const selectDeviceSQL = `
SELECT imei, variant, profile_id, profile_version,
       COALESCE(iccid, ''), COALESCE(msisdn, ''), COALESCE(firmware, ''),
       first_seen, last_seen, state
FROM device
WHERE tenant_id = $1 AND imei = $2`

// Device returns one device.
func (s *Store) Device(ctx context.Context, imei canonical.DeviceID) (Device, error) {
	var d Device
	var id string
	row := s.db.QueryRow(ctx, selectDeviceSQL, string(s.tenant), string(imei))
	if err := row.Scan(&id, &d.Variant, &d.ProfileID, &d.ProfileVersion,
		&d.ICCID, &d.MSISDN, &d.Firmware, &d.FirstSeen, &d.LastSeen, &d.State); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Device{}, fmt.Errorf("%w: device %s", ErrNotFound, string(imei))
		}
		return Device{}, fmt.Errorf("store: read device %s: %w", string(imei), err)
	}
	d.IMEI = canonical.DeviceID(id)
	return d, nil
}

const listDevicesSQL = `
SELECT imei, variant, profile_id, profile_version,
       COALESCE(iccid, ''), COALESCE(msisdn, ''), COALESCE(firmware, ''),
       first_seen, last_seen, state
FROM device
WHERE tenant_id = $1 AND ($2 = '' OR state = $2)
ORDER BY last_seen DESC
LIMIT $3 OFFSET $4`

// ListDevices returns devices ordered by last activity, newest first.
//
// state filters when non-empty. The ordering is the one the console's fleet
// view uses and is served directly by device_tenant_last_seen_idx.
func (s *Store) ListDevices(ctx context.Context, state string, limit, offset int) ([]Device, error) {
	limit = clampLimit(limit)
	rows, err := s.db.Query(ctx, listDevicesSQL, string(s.tenant), state, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("store: list devices: %w", err)
	}
	defer rows.Close()

	out := make([]Device, 0, limit)
	for rows.Next() {
		var d Device
		var id string
		if serr := rows.Scan(&id, &d.Variant, &d.ProfileID, &d.ProfileVersion,
			&d.ICCID, &d.MSISDN, &d.Firmware, &d.FirstSeen, &d.LastSeen, &d.State); serr != nil {
			return nil, fmt.Errorf("store: scan device: %w", serr)
		}
		d.IMEI = canonical.DeviceID(id)
		out = append(out, d)
	}
	if rerr := rows.Err(); rerr != nil {
		return nil, fmt.Errorf("store: iterate devices: %w", rerr)
	}
	return out, nil
}

// LocationPoint is one stored position, as the console reads it.
type LocationPoint struct {
	EventID     string
	IMEI        canonical.DeviceID
	TS          time.Time
	ReceivedAt  time.Time
	ClockSkewMS int64
	// Latitude and Longitude are zero when the row has no geometry, which is
	// how a device that never obtained a fix is stored. Check HasFix.
	Latitude   float64
	Longitude  float64
	HasFix     bool
	SpeedKPH   float64
	Heading    int16
	AltitudeM  int32
	Fixed      bool
	AlarmBits  int64
	StatusBits int64
	ProfileID  string
}

const selectTrackSQL = `
SELECT event_id, imei, ts, received_at, clock_skew_ms,
       COALESCE(ST_Y(geom::geometry), 0), COALESCE(ST_X(geom::geometry), 0), geom IS NOT NULL,
       speed_kph, heading, altitude_m, fixed, alarm_bits, status_bits, profile_id
FROM location
WHERE tenant_id = $1 AND imei = $2 AND ts >= $3 AND ts < $4
ORDER BY ts DESC
LIMIT $5`

// Track returns one device's positions in a time window, newest first.
//
// This is the query the whole location schema is shaped around: it prunes to
// the months the window touches and then walks location_imei_ts_idx. The half-
// open window is deliberate, so consecutive queries tile without overlapping a
// point onto two pages.
func (s *Store) Track(ctx context.Context, imei canonical.DeviceID, from, to time.Time, limit int) ([]LocationPoint, error) {
	limit = clampLimit(limit)
	rows, err := s.db.Query(ctx, selectTrackSQL, string(s.tenant), string(imei), from.UTC(), to.UTC(), limit)
	if err != nil {
		return nil, fmt.Errorf("store: read track for %s: %w", string(imei), err)
	}
	defer rows.Close()

	out := make([]LocationPoint, 0, limit)
	for rows.Next() {
		var (
			p  LocationPoint
			id string
		)
		if serr := rows.Scan(&p.EventID, &id, &p.TS, &p.ReceivedAt, &p.ClockSkewMS,
			&p.Latitude, &p.Longitude, &p.HasFix, &p.SpeedKPH, &p.Heading,
			&p.AltitudeM, &p.Fixed, &p.AlarmBits, &p.StatusBits, &p.ProfileID); serr != nil {
			return nil, fmt.Errorf("store: scan location: %w", serr)
		}
		p.IMEI = canonical.DeviceID(id)
		out = append(out, p)
	}
	if rerr := rows.Err(); rerr != nil {
		return nil, fmt.Errorf("store: iterate track: %w", rerr)
	}
	return out, nil
}

const selectLastPositionSQL = `
SELECT event_id, imei, ts, received_at, clock_skew_ms,
       COALESCE(ST_Y(geom::geometry), 0), COALESCE(ST_X(geom::geometry), 0), geom IS NOT NULL,
       speed_kph, heading, altitude_m, fixed, alarm_bits, status_bits, profile_id
FROM location
WHERE tenant_id = $1 AND imei = $2 AND ts >= $3
ORDER BY ts DESC
LIMIT 1`

// LastPosition returns a device's newest position no older than notBefore.
//
// The lower bound is required rather than optional: without it the query has
// no partition to prune to and degenerates into a scan of every partition for
// a device that has been offline for a year. Callers should pass a horizon
// they actually care about, typically a few days.
func (s *Store) LastPosition(ctx context.Context, imei canonical.DeviceID, notBefore time.Time) (LocationPoint, error) {
	var (
		p  LocationPoint
		id string
	)
	row := s.db.QueryRow(ctx, selectLastPositionSQL, string(s.tenant), string(imei), notBefore.UTC())
	if err := row.Scan(&p.EventID, &id, &p.TS, &p.ReceivedAt, &p.ClockSkewMS,
		&p.Latitude, &p.Longitude, &p.HasFix, &p.SpeedKPH, &p.Heading,
		&p.AltitudeM, &p.Fixed, &p.AlarmBits, &p.StatusBits, &p.ProfileID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return LocationPoint{}, fmt.Errorf("%w: position for %s", ErrNotFound, string(imei))
		}
		return LocationPoint{}, fmt.Errorf("store: read last position for %s: %w", string(imei), err)
	}
	p.IMEI = canonical.DeviceID(id)
	return p, nil
}

// AlarmSummary is a stored alarm as the console reads it.
type AlarmSummary struct {
	EventID        string
	IMEI           canonical.DeviceID
	TS             time.Time
	Kind           string
	Severity       string
	Source         string
	RawWord        int64
	RawBit         int16
	Active         bool
	AcknowledgedAt *time.Time
	AcknowledgedBy string
}

const selectOpenAlarmsSQL = `
SELECT event_id, imei, ts, kind, severity, source, raw_word, raw_bit, active,
       acknowledged_at, COALESCE(acknowledged_by, '')
FROM alarm
WHERE tenant_id = $1 AND acknowledged_at IS NULL AND ($2 = '' OR imei = $2)
ORDER BY ts DESC
LIMIT $3`

// OpenAlarms returns unacknowledged alarms, newest first.
//
// imei filters when non-empty. This is the operator work queue and is served
// by the partial index alarm_open_idx, which stays small forever because
// acknowledged rows leave it.
func (s *Store) OpenAlarms(ctx context.Context, imei canonical.DeviceID, limit int) ([]AlarmSummary, error) {
	limit = clampLimit(limit)
	rows, err := s.db.Query(ctx, selectOpenAlarmsSQL, string(s.tenant), string(imei), limit)
	if err != nil {
		return nil, fmt.Errorf("store: read open alarms: %w", err)
	}
	defer rows.Close()

	out := make([]AlarmSummary, 0, limit)
	for rows.Next() {
		var (
			a  AlarmSummary
			id string
		)
		if serr := rows.Scan(&a.EventID, &id, &a.TS, &a.Kind, &a.Severity, &a.Source,
			&a.RawWord, &a.RawBit, &a.Active, &a.AcknowledgedAt, &a.AcknowledgedBy); serr != nil {
			return nil, fmt.Errorf("store: scan alarm: %w", serr)
		}
		a.IMEI = canonical.DeviceID(id)
		out = append(out, a)
	}
	if rerr := rows.Err(); rerr != nil {
		return nil, fmt.Errorf("store: iterate alarms: %w", rerr)
	}
	return out, nil
}

const selectFindingsSQL = `
SELECT id, imei, session_id, kind, "key", detail, first_seen, last_seen, "count"
FROM protocol_finding
WHERE tenant_id = $1 AND ($2 = '' OR imei = $2)
ORDER BY "count" DESC, last_seen DESC
LIMIT $3`

// StoredFinding is an aggregated finding with its database identity.
type StoredFinding struct {
	ID int64
	FindingRow
}

// TopFindings returns aggregated findings, most frequent first.
//
// Frequency order rather than recency, because the aggregate of this table is
// in effect the gap report for the vendor's undocumented protocol bindings:
// the item worth working on is the one happening a million times, not the one
// that happened last.
func (s *Store) TopFindings(ctx context.Context, imei string, limit int) ([]StoredFinding, error) {
	limit = clampLimit(limit)
	rows, err := s.db.Query(ctx, selectFindingsSQL, string(s.tenant), imei, limit)
	if err != nil {
		return nil, fmt.Errorf("store: read findings: %w", err)
	}
	defer rows.Close()

	out := make([]StoredFinding, 0, limit)
	for rows.Next() {
		var f StoredFinding
		if serr := rows.Scan(&f.ID, &f.IMEI, &f.SessionID, &f.Kind, &f.Key,
			&f.Detail, &f.FirstSeen, &f.LastSeen, &f.Count); serr != nil {
			return nil, fmt.Errorf("store: scan finding: %w", serr)
		}
		out = append(out, f)
	}
	if rerr := rows.Err(); rerr != nil {
		return nil, fmt.Errorf("store: iterate findings: %w", rerr)
	}
	return out, nil
}

// SessionSummary is one stored connection.
type SessionSummary struct {
	ID             string
	IMEI           canonical.DeviceID
	NodeID         string
	RemoteAddr     string
	ProfileVersion string
	StartedAt      time.Time
	EndedAt        *time.Time
	CloseReason    string
}

const selectSessionsSQL = `
SELECT id, imei, node_id, remote_addr, profile_version, started_at, ended_at,
       COALESCE(close_reason, '')
FROM session
WHERE tenant_id = $1 AND ($2 = '' OR imei = $2)
ORDER BY started_at DESC
LIMIT $3`

// Sessions returns connection history, newest first.
//
// imei filters when non-empty. This is what turns "the device keeps dropping"
// into a measurement: a device reconnecting every ninety seconds is visible
// here as a wall of short sessions rather than as a hunch in a log file.
func (s *Store) Sessions(ctx context.Context, imei canonical.DeviceID, limit int) ([]SessionSummary, error) {
	limit = clampLimit(limit)
	rows, err := s.db.Query(ctx, selectSessionsSQL, string(s.tenant), string(imei), limit)
	if err != nil {
		return nil, fmt.Errorf("store: read sessions: %w", err)
	}
	defer rows.Close()

	out := make([]SessionSummary, 0, limit)
	for rows.Next() {
		var (
			ss SessionSummary
			id string
		)
		if serr := rows.Scan(&ss.ID, &id, &ss.NodeID, &ss.RemoteAddr, &ss.ProfileVersion,
			&ss.StartedAt, &ss.EndedAt, &ss.CloseReason); serr != nil {
			return nil, fmt.Errorf("store: scan session: %w", serr)
		}
		ss.IMEI = canonical.DeviceID(id)
		out = append(out, ss)
	}
	if rerr := rows.Err(); rerr != nil {
		return nil, fmt.Errorf("store: iterate sessions: %w", rerr)
	}
	return out, nil
}

// VerifyAudit walks the tenant's whole audit chain in pages and verifies it.
//
// It is a full pass by design: a hash chain proves nothing when only part of it
// is checked, because the cheapest tampering is to delete a row and hope
// nobody reads across the gap.
func (s *Store) VerifyAudit(ctx context.Context, pageSize int) (checked int, err error) {
	pageSize = clampLimit(pageSize)
	var (
		after int64
		prev  = GenesisHash
	)
	for {
		page, perr := s.AuditPage(ctx, after, pageSize)
		if perr != nil {
			return checked, perr
		}
		if len(page) == 0 {
			return checked, nil
		}
		// Splice the running head onto the page so a break at a page boundary
		// is detected rather than reset.
		if page[0].PrevHash != prev {
			return checked, fmt.Errorf("%w: seq %d links to %s, expected %s",
				ErrAuditChainBroken, page[0].Seq, short(page[0].PrevHash), short(prev))
		}
		if verr := VerifyAuditChainFrom(prev, page); verr != nil {
			return checked, verr
		}
		checked += len(page)
		prev = page[len(page)-1].Hash
		after = page[len(page)-1].Seq
	}
}
