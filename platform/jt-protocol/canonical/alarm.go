package canonical

import "fmt"

// AlarmKind is a protocol-agnostic alarm condition.
//
// These are canonical names, not protocol bit positions. The mapping from a
// JT/T 808 alarm-word bit, an extended TLV, or a pass-through payload to one of
// these values lives in the device profile, because no requirement document
// states that mapping and it differs between vendors.
//
// Adding a value here is deliberately a breaking change for exhaustive
// switches. The `exhaustive` linter is enabled on this type precisely so that
// when an AIS-140 decoder or a new vendor introduces an alarm, every consumer
// that must handle it fails the build rather than silently ignoring it.
type AlarmKind uint16

// Canonical alarm kinds.
//
// Grouped by origin. Only a small subset is actually mandated by the three
// requirement documents — collision/G-sensor on all variants and SOS on
// Front+Rear. The remainder are standard JT/T 808 conditions or are required by
// the program plan's risk register, and are defined here so that a device which
// reports them has somewhere canonical to land.
const (
	AlarmKindUnspecified AlarmKind = iota

	// --- Human-triggered. Front+Rear is the only variant with a physical
	// SOS input ("1-ch SOS / 1-ch Low output").
	AlarmKindSOS

	// --- Motion and driving, from the 3-axis G-sensor present on all variants.
	AlarmKindCollision
	AlarmKindRollover
	AlarmKindHarshBraking
	AlarmKindHarshAcceleration
	AlarmKindHarshCornering
	AlarmKindOverspeed

	// --- Power and hardware. Required by the program plan's parking-mode
	// battery-drain risk, which demands low-voltage cutoff and sleep-current
	// validation over long idle periods.
	AlarmKindMainPowerCut
	AlarmKindMainPowerUnderVoltage
	AlarmKindBackupBatteryLow
	AlarmKindGNSSAntennaCut
	AlarmKindGNSSAntennaShort
	AlarmKindGNSSModuleFault

	// --- Storage. The risk register promotes SD health reporting "from
	// 'future enhancement' to mandatory".
	AlarmKindStorageFault
	AlarmKindStorageRemoved
	AlarmKindStorageFull

	// --- Camera and media.
	AlarmKindCameraFault
	AlarmKindVideoSignalLost
	AlarmKindVideoRecordingStopped

	// --- Tamper. Program plan: "Driver tampering - lens covered, unit
	// unplugged, SD removed - needs both alarms and an ops process."
	AlarmKindLensCovered
	AlarmKindUnitUnplugged
	AlarmKindEnclosureOpened

	// --- Driver monitoring. Front+Cabin requires a DMS status query, but no
	// requirement document defines an alert taxonomy. These are placeholders
	// bound by the device profile once the vendor supplies the dialect
	// (Su-biao T/JSATL12, Yue-biao T/GDRTA002, or proprietary pass-through).
	AlarmKindDMSFatigue
	AlarmKindDMSDistraction
	AlarmKindDMSPhoneUse
	AlarmKindDMSSmoking
	AlarmKindDMSNoDriver
	AlarmKindDMSSeatbeltUnfastened

	// --- Advanced driver assistance. Not mentioned in any requirement
	// document; defined so an ADAS-capable firmware has a canonical target.
	AlarmKindADASForwardCollision
	AlarmKindADASLaneDeparture
	AlarmKindADASHeadwayWarning
	AlarmKindADASPedestrian

	// --- Geo and operational.
	AlarmKindGeofenceEnter
	AlarmKindGeofenceExit
	AlarmKindIllegalIgnition
	AlarmKindIllegalDisplacement
	AlarmKindFatigueDriving
	AlarmKindParkingTimeout

	// AlarmKindUnknown is asserted when a device reports an alarm the active
	// profile does not map. The raw bit is preserved in [Alarm.Raw] and a
	// protocol finding is recorded. A frame is never dropped for this reason.
	AlarmKindUnknown
)

var alarmKindNames = map[AlarmKind]string{
	AlarmKindUnspecified:           nameUnspecified,
	AlarmKindSOS:                   "sos",
	AlarmKindCollision:             "collision",
	AlarmKindRollover:              "rollover",
	AlarmKindHarshBraking:          "harsh_braking",
	AlarmKindHarshAcceleration:     "harsh_acceleration",
	AlarmKindHarshCornering:        "harsh_cornering",
	AlarmKindOverspeed:             "overspeed",
	AlarmKindMainPowerCut:          "main_power_cut",
	AlarmKindMainPowerUnderVoltage: "main_power_under_voltage",
	AlarmKindBackupBatteryLow:      "backup_battery_low",
	AlarmKindGNSSAntennaCut:        "gnss_antenna_cut",
	AlarmKindGNSSAntennaShort:      "gnss_antenna_short",
	AlarmKindGNSSModuleFault:       "gnss_module_fault",
	AlarmKindStorageFault:          "storage_fault",
	AlarmKindStorageRemoved:        "storage_removed",
	AlarmKindStorageFull:           "storage_full",
	AlarmKindCameraFault:           "camera_fault",
	AlarmKindVideoSignalLost:       "video_signal_lost",
	AlarmKindVideoRecordingStopped: "video_recording_stopped",
	AlarmKindLensCovered:           "lens_covered",
	AlarmKindUnitUnplugged:         "unit_unplugged",
	AlarmKindEnclosureOpened:       "enclosure_opened",
	AlarmKindDMSFatigue:            "dms_fatigue",
	AlarmKindDMSDistraction:        "dms_distraction",
	AlarmKindDMSPhoneUse:           "dms_phone_use",
	AlarmKindDMSSmoking:            "dms_smoking",
	AlarmKindDMSNoDriver:           "dms_no_driver",
	AlarmKindDMSSeatbeltUnfastened: "dms_seatbelt_unfastened",
	AlarmKindADASForwardCollision:  "adas_forward_collision",
	AlarmKindADASLaneDeparture:     "adas_lane_departure",
	AlarmKindADASHeadwayWarning:    "adas_headway_warning",
	AlarmKindADASPedestrian:        "adas_pedestrian",
	AlarmKindGeofenceEnter:         "geofence_enter",
	AlarmKindGeofenceExit:          "geofence_exit",
	AlarmKindIllegalIgnition:       "illegal_ignition",
	AlarmKindIllegalDisplacement:   "illegal_displacement",
	AlarmKindFatigueDriving:        "fatigue_driving",
	AlarmKindParkingTimeout:        "parking_timeout",
	AlarmKindUnknown:               "unknown",
}

// String implements [fmt.Stringer].
func (k AlarmKind) String() string {
	if name, ok := alarmKindNames[k]; ok {
		return name
	}
	return fmt.Sprintf("AlarmKind(%d)", uint16(k))
}

// Valid reports whether k is a defined, non-zero alarm kind.
func (k AlarmKind) Valid() bool {
	_, ok := alarmKindNames[k]
	return ok && k != AlarmKindUnspecified
}

// Severity ranks an alarm for operator triage.
type Severity uint8

// Alarm severities.
const (
	SeverityUnspecified Severity = iota
	SeverityInfo
	SeverityWarning
	SeverityCritical
)

var severityNames = [...]string{
	SeverityUnspecified: nameUnspecified,
	SeverityInfo:        "info",
	SeverityWarning:     "warning",
	SeverityCritical:    "critical",
}

// String implements [fmt.Stringer].
func (s Severity) String() string {
	if int(s) >= len(severityNames) {
		return fmt.Sprintf("Severity(%d)", uint8(s))
	}
	return severityNames[s]
}

// AlarmSource records where in the protocol an alarm was observed. It exists so
// that a packet-capture audit can trace any alarm back to the exact bytes that
// produced it, and so that a profile correction can be validated against
// history.
type AlarmSource uint8

// Alarm sources.
const (
	AlarmSourceUnspecified AlarmSource = iota
	// AlarmSourceStatusWord is the fixed alarm bitfield of a location report.
	AlarmSourceStatusWord
	// AlarmSourceExtendedTLV is a variable TLV appended to a location report.
	AlarmSourceExtendedTLV
	// AlarmSourcePassthrough is a vendor pass-through message body.
	AlarmSourcePassthrough
	// AlarmSourceSMS is an out-of-band SMS response.
	AlarmSourceSMS
	// AlarmSourceDerived is asserted by the platform rather than the device,
	// for example a session-loss-implied disconnect.
	AlarmSourceDerived
)

var alarmSourceNames = [...]string{
	AlarmSourceUnspecified: nameUnspecified,
	AlarmSourceStatusWord:  "status_word",
	AlarmSourceExtendedTLV: "extended_tlv",
	AlarmSourcePassthrough: "passthrough",
	AlarmSourceSMS:         "sms",
	AlarmSourceDerived:     "derived",
}

// String implements [fmt.Stringer].
//
// It lives here rather than in each consumer because two packages had already
// written their own mapping switches, which puts the canonical vocabulary in
// several places and lets them drift apart silently.
func (s AlarmSource) String() string {
	if int(s) >= len(alarmSourceNames) {
		return fmt.Sprintf("AlarmSource(%d)", uint8(s))
	}
	return alarmSourceNames[s]
}

// Alarm is a single alarm condition asserting or clearing.
type Alarm struct {
	Kind     AlarmKind
	Severity Severity
	Source   AlarmSource

	// Active distinguishes assertion from clearing. JT/T 808 alarm bits are
	// level-triggered: the bit stays set for as long as the condition holds,
	// so consumers must edge-detect rather than treating every report as a new
	// incident.
	Active bool

	// Raw preserves the protocol-level origin so an alarm can always be traced
	// back to bytes, including when Kind is AlarmKindUnknown.
	Raw RawAlarm
}

// RawAlarm is the untranslated protocol origin of an [Alarm].
type RawAlarm struct {
	// Word is the full bitfield the alarm was read from, when Source is
	// AlarmSourceStatusWord.
	Word uint32
	// Bit is the bit position within Word, or within a TLV value.
	Bit int
	// TLVID is the TLV identifier, when Source is AlarmSourceExtendedTLV.
	TLVID uint8
}

// RawTLV is a type-length-value item the active profile did not recognise.
//
// Unknown TLVs are never discarded. They are carried on the event, persisted,
// and surfaced as protocol findings so that a human can promote them into the
// device profile. Silently dropping them is how vendor deviations stay
// invisible for months.
type RawTLV struct {
	ID    uint8
	Value []byte
}
