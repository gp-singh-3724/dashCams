package bus

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/dashcams/platform/jt-protocol/canonical"
	"github.com/dashcams/platform/jt-protocol/protocol"
)

// WireVersion is the version stamped on every payload this package produces.
//
// It is a single integer at a fixed key, present from the first message, so
// that a consumer written today can reject a payload from a future gateway
// instead of misreading it. Adding a field does not bump it; changing the
// meaning of a field does, and that is the only reason to.
const WireVersion = 1

// EventEnvelope is the JSON wire form of a [canonical.Event].
//
// The shape is flat and named: one object, snake_case keys, enumerations as
// names, timestamps as RFC 3339 in UTC, durations as explicit millisecond
// integers. It is read by the persister, the alarm processor and the console,
// and excerpts of it end up in vendor conversations, so it is a published
// contract rather than an implementation detail of the gateway.
//
// Optional payloads are pointers and omitted when absent, so a position report
// does not carry five null objects.
type EventEnvelope struct {
	// Version is [WireVersion].
	Version int `json:"v"`
	// TenantID scopes the event. Also present in the subject; duplicated here
	// so a stored payload is self-describing without its routing key.
	TenantID string `json:"tenant_id"`
	// DeviceID is the 15-digit IMEI, or [UnknownDeviceToken] for a session that
	// has not identified itself yet.
	DeviceID string `json:"device_id"`
	// Kind selects which payload below is populated.
	Kind canonical.EventKind `json:"kind"`
	// OccurredAt is the device's timestamp, in UTC.
	OccurredAt time.Time `json:"occurred_at"`
	// ReceivedAt is the gateway's timestamp, in UTC.
	ReceivedAt time.Time `json:"received_at"`
	// ClockSkewMS is OccurredAt minus ReceivedAt in milliseconds. Carried
	// explicitly because device clock drift is expected rather than
	// exceptional, and a consumer must not have to recompute it to notice.
	ClockSkewMS int64 `json:"clock_skew_ms"`
	// Sequence is the protocol serial number, for correlating back to a frame.
	Sequence uint16 `json:"sequence"`
	// ProfileID names the device profile used to decode the event, so a stored
	// event can be re-interpreted when a profile is corrected.
	ProfileID string `json:"profile_id,omitempty"`

	Position  *PositionWire  `json:"position,omitempty"`
	Status    *StatusWire    `json:"status,omitempty"`
	Health    *HealthWire    `json:"health,omitempty"`
	Media     *MediaWire     `json:"media,omitempty"`
	Lifecycle *LifecycleWire `json:"lifecycle,omitempty"`

	// Alarms is populated for alarm and tamper events, and may also be present
	// on a position report because JT/T 808 carries the alarm bitfield inside
	// the location message.
	Alarms []AlarmWire `json:"alarms,omitempty"`

	// Raw locates the archived frame. It never carries the frame's bytes.
	Raw *RawRefWire `json:"raw,omitempty"`
}

// PositionWire is a location fix on the wire.
type PositionWire struct {
	Latitude   float64 `json:"latitude"`
	Longitude  float64 `json:"longitude"`
	AltitudeM  int32   `json:"altitude_m"`
	SpeedKPH   float64 `json:"speed_kph"`
	HeadingDeg uint16  `json:"heading_deg"`
	// Fixed is false when the coordinates are the last known values rather than
	// a live fix, and must be checked before the coordinates are trusted.
	Fixed          bool              `json:"fixed"`
	Constellations []string          `json:"constellations,omitempty"`
	Satellites     uint8             `json:"satellites,omitempty"`
	OdometerKM     float64           `json:"odometer_km,omitempty"`
	Extras         map[string]string `json:"extras,omitempty"`
	// Unknown carries TLVs the profile did not recognise. Preserved on the wire
	// so that a vendor deviation is visible to a consumer, not only to the
	// gateway that saw it.
	Unknown []RawTLVWire `json:"unknown,omitempty"`
}

// RawTLVWire is an unrecognised protocol TLV.
type RawTLVWire struct {
	ID uint8 `json:"id"`
	// ValueHex is the value as lower-case hex. Hex rather than base64 because
	// this field exists to be pasted into a conversation with a vendor.
	ValueHex string `json:"value_hex"`
}

// StatusWire is device operating state on the wire.
type StatusWire struct {
	IgnitionOn     bool `json:"ignition_on"`
	Recording      bool `json:"recording"`
	PrivacyEnabled bool `json:"privacy_enabled"`
	// Channels is keyed by canonical camera role, never by a vendor channel
	// number.
	Channels map[canonical.ChannelRole]ChannelStatusWire `json:"channels,omitempty"`
}

// ChannelStatusWire is one camera channel's state.
type ChannelStatusWire struct {
	Present    bool `json:"present"`
	Recording  bool `json:"recording"`
	SignalLost bool `json:"signal_lost"`
}

// HealthWire is device self-reported condition.
type HealthWire struct {
	Storage *StorageHealthWire `json:"storage,omitempty"`
	Power   *PowerHealthWire   `json:"power,omitempty"`
	// SignalStrengthDBM is the cellular RSSI, or zero when not reported.
	SignalStrengthDBM int8 `json:"signal_strength_dbm,omitempty"`
}

// StorageHealthWire describes the removable card.
type StorageHealthWire struct {
	TotalBytes uint64 `json:"total_bytes"`
	FreeBytes  uint64 `json:"free_bytes"`
	Healthy    bool   `json:"healthy"`
	Present    bool   `json:"present"`
	// LockedBytes is storage consumed by collision-locked clips, which are
	// exempt from loop overwrite and will fill the card if never retrieved.
	LockedBytes uint64 `json:"locked_bytes"`
}

// PowerHealthWire describes the device power state.
type PowerHealthWire struct {
	MainVoltageMV   uint32 `json:"main_voltage_mv"`
	BackupVoltageMV uint32 `json:"backup_voltage_mv"`
	OnBackupPower   bool   `json:"on_backup_power"`
}

// MediaWire announces media held on the device or already uploaded.
type MediaWire struct {
	Channel   canonical.ChannelRole `json:"channel"`
	Type      string                `json:"type"`
	StartedAt time.Time             `json:"started_at"`
	EndedAt   time.Time             `json:"ended_at"`
	SizeBytes uint64                `json:"size_bytes"`
	Locked    bool                  `json:"locked"`
	// StorageKey is the object-store key, empty while the media exists only on
	// the device.
	StorageKey string `json:"storage_key,omitempty"`
}

// LifecycleWire is a session transition.
type LifecycleWire struct {
	Transition string `json:"transition"`
	Reason     string `json:"reason,omitempty"`
	// RemoteAddr is retained because the platform must be able to prove devices
	// never contact endpoints outside the private APN.
	RemoteAddr string `json:"remote_addr,omitempty"`
}

// AlarmWire is one alarm condition on the wire.
type AlarmWire struct {
	Kind     canonical.AlarmKind `json:"kind"`
	Severity canonical.Severity  `json:"severity"`
	Source   string              `json:"source"`
	// Active distinguishes assertion from clearing. JT/T 808 alarm bits are
	// level-triggered, so a consumer must edge-detect rather than treat every
	// report as a new incident.
	Active bool `json:"active"`
	// Raw preserves the protocol origin, including when Kind is unknown.
	Raw RawAlarmWire `json:"raw"`
}

// RawAlarmWire is the untranslated origin of an alarm.
type RawAlarmWire struct {
	Word  uint32 `json:"word"`
	Bit   int    `json:"bit"`
	TLVID uint8  `json:"tlv_id,omitempty"`
}

// RawRefWire locates the archived frame an event was decoded from.
type RawRefWire struct {
	CaptureID string `json:"capture_id"`
	Offset    int64  `json:"offset"`
	Length    int32  `json:"length"`
}

// FindingEnvelope is the JSON wire form of a [protocol.Finding].
//
// Findings travel on the bus rather than in the log pipeline because they are
// data — the input to the device-profile corrections that make a vendor
// deviation visible in a week instead of a quarter — and because per-GB log
// ingestion pricing makes the log pipeline the wrong place for anything a
// misbehaving fleet can produce at line rate.
type FindingEnvelope struct {
	Version  int    `json:"v"`
	TenantID string `json:"tenant_id"`
	DeviceID string `json:"device_id"`
	// SessionID ties a finding to one connection, so a burst from a single
	// misbehaving session is distinguishable from a fleet-wide deviation.
	SessionID  string    `json:"session_id"`
	ObservedAt time.Time `json:"observed_at"`
	Kind       string    `json:"kind"`
	// Key groups identical findings for counting, e.g. "msgid:0x8F01".
	Key    string `json:"key"`
	Detail string `json:"detail"`
	// Offset is the byte offset within the frame, or -1 when not byte-specific.
	Offset int `json:"offset"`
}

// EncodeEvent renders an event as its JSON wire form.
func EncodeEvent(ev canonical.Event) ([]byte, error) {
	env := NewEventEnvelope(ev)
	b, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("%w: event: %w", ErrEncode, err)
	}
	return b, nil
}

// NewEventEnvelope converts a canonical event into its wire form.
func NewEventEnvelope(ev canonical.Event) EventEnvelope {
	env := EventEnvelope{
		Version:     WireVersion,
		TenantID:    string(ev.TenantID),
		DeviceID:    DeviceToken(ev.DeviceID),
		Kind:        ev.Kind,
		OccurredAt:  ev.OccurredAt.UTC(),
		ReceivedAt:  ev.ReceivedAt.UTC(),
		ClockSkewMS: ev.ClockSkew.Milliseconds(),
		Sequence:    ev.Sequence,
		ProfileID:   ev.ProfileID,
	}

	if p := ev.Position; p != nil {
		pw := &PositionWire{
			Latitude:       p.Latitude,
			Longitude:      p.Longitude,
			AltitudeM:      p.AltitudeM,
			SpeedKPH:       p.SpeedKPH,
			HeadingDeg:     p.HeadingDeg,
			Fixed:          p.Fixed,
			Constellations: encodeConstellations(p.Constellations),
			Satellites:     p.Satellites,
			OdometerKM:     p.OdometerKM,
			Extras:         p.Extras,
		}
		if len(p.Unknown) > 0 {
			pw.Unknown = make([]RawTLVWire, 0, len(p.Unknown))
			for _, t := range p.Unknown {
				pw.Unknown = append(pw.Unknown, RawTLVWire{ID: t.ID, ValueHex: hex.EncodeToString(t.Value)})
			}
		}
		env.Position = pw
	}

	if s := ev.Status; s != nil {
		sw := &StatusWire{
			IgnitionOn:     s.IgnitionOn,
			Recording:      s.Recording,
			PrivacyEnabled: s.PrivacyEnabled,
		}
		if len(s.Channels) > 0 {
			sw.Channels = make(map[canonical.ChannelRole]ChannelStatusWire, len(s.Channels))
			for role, cs := range s.Channels {
				sw.Channels[role] = ChannelStatusWire{
					Present:    cs.Present,
					Recording:  cs.Recording,
					SignalLost: cs.SignalLost,
				}
			}
		}
		env.Status = sw
	}

	if h := ev.Health; h != nil {
		hw := &HealthWire{SignalStrengthDBM: h.SignalStrength}
		if st := h.Storage; st != nil {
			hw.Storage = &StorageHealthWire{
				TotalBytes:  st.TotalBytes,
				FreeBytes:   st.FreeBytes,
				Healthy:     st.Healthy,
				Present:     st.Present,
				LockedBytes: st.LockedBytes,
			}
		}
		if pw := h.Power; pw != nil {
			hw.Power = &PowerHealthWire{
				MainVoltageMV:   pw.MainVoltageMV,
				BackupVoltageMV: pw.BackupVoltageMV,
				OnBackupPower:   pw.OnBackupPower,
			}
		}
		env.Health = hw
	}

	if m := ev.Media; m != nil {
		env.Media = &MediaWire{
			Channel:    m.Channel,
			Type:       mediaTypeText.name(m.Type),
			StartedAt:  m.StartedAt.UTC(),
			EndedAt:    m.EndedAt.UTC(),
			SizeBytes:  m.SizeBytes,
			Locked:     m.Locked,
			StorageKey: m.StorageKey,
		}
	}

	if l := ev.Lifecycle; l != nil {
		env.Lifecycle = &LifecycleWire{
			Transition: lifecycleText.name(l.Transition),
			Reason:     l.Reason,
			RemoteAddr: l.RemoteAddr,
		}
	}

	if len(ev.Alarms) > 0 {
		env.Alarms = make([]AlarmWire, 0, len(ev.Alarms))
		for _, a := range ev.Alarms {
			env.Alarms = append(env.Alarms, AlarmWire{
				Kind:     a.Kind,
				Severity: a.Severity,
				Source:   alarmSourceText.name(a.Source),
				Active:   a.Active,
				Raw:      RawAlarmWire{Word: a.Raw.Word, Bit: a.Raw.Bit, TLVID: a.Raw.TLVID},
			})
		}
	}

	if !ev.Raw.Zero() {
		env.Raw = &RawRefWire{CaptureID: ev.Raw.CaptureID, Offset: ev.Raw.Offset, Length: ev.Raw.Length}
	}

	return env
}

// DecodeEvent parses a payload into an envelope.
//
// It is strict: an unknown enumeration name is an error rather than a silent
// zero value, because a consumer that quietly reads an unrecognised alarm as
// "unspecified" is a consumer that will never alert on a new one.
func DecodeEvent(payload []byte) (EventEnvelope, error) {
	var env EventEnvelope
	if err := json.Unmarshal(payload, &env); err != nil {
		return EventEnvelope{}, fmt.Errorf("%w: event: %w", ErrDecode, err)
	}
	if env.Version != WireVersion {
		return EventEnvelope{}, fmt.Errorf("%w: event wire version %d, want %d", ErrDecode, env.Version, WireVersion)
	}
	return env, nil
}

// Canonical converts an envelope back into a [canonical.Event].
//
// The round trip is lossy in exactly one documented way: the device identifier
// is [UnknownDeviceToken] for a session that never authenticated, and becomes
// an empty [canonical.DeviceID] rather than an invalid one.
func (e EventEnvelope) Canonical() (canonical.Event, error) {
	ev := canonical.Event{
		TenantID:   canonical.TenantID(e.TenantID),
		Kind:       e.Kind,
		OccurredAt: e.OccurredAt.UTC(),
		ReceivedAt: e.ReceivedAt.UTC(),
		ClockSkew:  time.Duration(e.ClockSkewMS) * time.Millisecond,
		Sequence:   e.Sequence,
		ProfileID:  e.ProfileID,
	}
	if e.DeviceID != UnknownDeviceToken && e.DeviceID != "" {
		id, err := canonical.ParseDeviceID(e.DeviceID)
		if err != nil {
			return canonical.Event{}, fmt.Errorf("%w: device id: %w", ErrDecode, err)
		}
		ev.DeviceID = id
	}

	if p := e.Position; p != nil {
		cons, err := decodeConstellations(p.Constellations)
		if err != nil {
			return canonical.Event{}, err
		}
		pos := &canonical.Position{
			Latitude:       p.Latitude,
			Longitude:      p.Longitude,
			AltitudeM:      p.AltitudeM,
			SpeedKPH:       p.SpeedKPH,
			HeadingDeg:     p.HeadingDeg,
			Fixed:          p.Fixed,
			Constellations: cons,
			Satellites:     p.Satellites,
			OdometerKM:     p.OdometerKM,
			Extras:         p.Extras,
		}
		if len(p.Unknown) > 0 {
			pos.Unknown = make([]canonical.RawTLV, 0, len(p.Unknown))
			for _, t := range p.Unknown {
				raw, derr := hex.DecodeString(t.ValueHex)
				if derr != nil {
					return canonical.Event{}, fmt.Errorf("%w: tlv 0x%02X value: %w", ErrDecode, t.ID, derr)
				}
				pos.Unknown = append(pos.Unknown, canonical.RawTLV{ID: t.ID, Value: raw})
			}
		}
		ev.Position = pos
	}

	if s := e.Status; s != nil {
		st := &canonical.Status{
			IgnitionOn:     s.IgnitionOn,
			Recording:      s.Recording,
			PrivacyEnabled: s.PrivacyEnabled,
		}
		if len(s.Channels) > 0 {
			st.Channels = make(map[canonical.ChannelRole]canonical.ChannelStatus, len(s.Channels))
			for role, cs := range s.Channels {
				st.Channels[role] = canonical.ChannelStatus{
					Present:    cs.Present,
					Recording:  cs.Recording,
					SignalLost: cs.SignalLost,
				}
			}
		}
		ev.Status = st
	}

	if h := e.Health; h != nil {
		hh := &canonical.Health{SignalStrength: h.SignalStrengthDBM}
		if st := h.Storage; st != nil {
			hh.Storage = &canonical.StorageHealth{
				TotalBytes:  st.TotalBytes,
				FreeBytes:   st.FreeBytes,
				Healthy:     st.Healthy,
				Present:     st.Present,
				LockedBytes: st.LockedBytes,
			}
		}
		if pw := h.Power; pw != nil {
			hh.Power = &canonical.PowerHealth{
				MainVoltageMV:   pw.MainVoltageMV,
				BackupVoltageMV: pw.BackupVoltageMV,
				OnBackupPower:   pw.OnBackupPower,
			}
		}
		ev.Health = hh
	}

	if m := e.Media; m != nil {
		mt, err := mediaTypeText.parse("media type", m.Type)
		if err != nil {
			return canonical.Event{}, err
		}
		ev.Media = &canonical.MediaRef{
			Channel:    m.Channel,
			Type:       mt,
			StartedAt:  m.StartedAt.UTC(),
			EndedAt:    m.EndedAt.UTC(),
			SizeBytes:  m.SizeBytes,
			Locked:     m.Locked,
			StorageKey: m.StorageKey,
		}
	}

	if l := e.Lifecycle; l != nil {
		tr, err := lifecycleText.parse("lifecycle transition", l.Transition)
		if err != nil {
			return canonical.Event{}, err
		}
		ev.Lifecycle = &canonical.Lifecycle{Transition: tr, Reason: l.Reason, RemoteAddr: l.RemoteAddr}
	}

	if len(e.Alarms) > 0 {
		ev.Alarms = make([]canonical.Alarm, 0, len(e.Alarms))
		for _, a := range e.Alarms {
			src, err := alarmSourceText.parse("alarm source", a.Source)
			if err != nil {
				return canonical.Event{}, err
			}
			ev.Alarms = append(ev.Alarms, canonical.Alarm{
				Kind:     a.Kind,
				Severity: a.Severity,
				Source:   src,
				Active:   a.Active,
				Raw:      canonical.RawAlarm{Word: a.Raw.Word, Bit: a.Raw.Bit, TLVID: a.Raw.TLVID},
			})
		}
	}

	if r := e.Raw; r != nil {
		ev.Raw = canonical.RawRef{CaptureID: r.CaptureID, Offset: r.Offset, Length: r.Length}
	}

	return ev, nil
}

// NewFindingEnvelope converts a finding into its wire form.
func NewFindingEnvelope(tenant, device, session string, observedAt time.Time, f protocol.Finding) FindingEnvelope {
	return FindingEnvelope{
		Version:    WireVersion,
		TenantID:   tenant,
		DeviceID:   device,
		SessionID:  session,
		ObservedAt: observedAt.UTC(),
		Kind:       findingKindText.name(f.Kind),
		Key:        f.Key,
		Detail:     f.Detail,
		Offset:     f.Offset,
	}
}

// EncodeFinding renders a finding envelope as JSON.
func EncodeFinding(env FindingEnvelope) ([]byte, error) {
	b, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("%w: finding: %w", ErrEncode, err)
	}
	return b, nil
}

// DecodeFinding parses a finding payload.
func DecodeFinding(payload []byte) (FindingEnvelope, error) {
	var env FindingEnvelope
	if err := json.Unmarshal(payload, &env); err != nil {
		return FindingEnvelope{}, fmt.Errorf("%w: finding: %w", ErrDecode, err)
	}
	if env.Version != WireVersion {
		return FindingEnvelope{}, fmt.Errorf("%w: finding wire version %d, want %d", ErrDecode, env.Version, WireVersion)
	}
	return env, nil
}

// Finding converts an envelope back into a [protocol.Finding].
func (f FindingEnvelope) Finding() (protocol.Finding, error) {
	kind, err := findingKindText.parse("finding kind", f.Kind)
	if err != nil {
		return protocol.Finding{}, err
	}
	return protocol.Finding{Kind: kind, Key: f.Key, Detail: f.Detail, Offset: f.Offset}, nil
}
