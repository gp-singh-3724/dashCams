package canonical

import (
	"errors"
	"fmt"
)

// Identity validation errors.
var (
	// ErrInvalidDeviceID indicates a device identifier that is not a
	// well-formed 15-digit IMEI.
	ErrInvalidDeviceID = errors.New("canonical: invalid device id")
	// ErrInvalidTenantID indicates an empty or malformed tenant identifier.
	ErrInvalidTenantID = errors.New("canonical: invalid tenant id")
)

// imeiLength is fixed by the requirement documents, which specify a 15-digit
// IMEI as "the sole identifier in the ecosystem".
const imeiLength = 15

// DeviceID is a device's 15-digit IMEI.
//
// The requirement documents are explicit that this is the only key: not the
// SIM, not the ICCID, not a vendor terminal ID. ICCID and MSISDN are reported
// attributes, never identifiers.
//
// Note that JT/T 808-2013 carries the terminal identifier as BCD[6], which
// holds only 12 digits and therefore cannot represent an IMEI. This is the
// structural reason the requirement documents mandate the 2019 edition, whose
// BCD[10] field holds 20 digits.
type DeviceID string

// ParseDeviceID validates s as a 15-digit IMEI and returns it as a [DeviceID].
//
// Validation is structural only: length and digits. The Luhn check digit is
// deliberately not enforced, because field devices are known to ship with
// invalid check digits and refusing them at the gateway would drop real
// traffic. Check-digit validity is surfaced separately by [DeviceID.LuhnValid]
// so it can be reported without being enforced.
func ParseDeviceID(s string) (DeviceID, error) {
	if len(s) != imeiLength {
		return "", fmt.Errorf("%w: got %d digits, want %d", ErrInvalidDeviceID, len(s), imeiLength)
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return "", fmt.Errorf("%w: non-digit %q at index %d", ErrInvalidDeviceID, s[i], i)
		}
	}
	return DeviceID(s), nil
}

// String implements [fmt.Stringer].
func (d DeviceID) String() string { return string(d) }

// Valid reports whether d is structurally a 15-digit IMEI.
func (d DeviceID) Valid() bool {
	_, err := ParseDeviceID(string(d))
	return err == nil
}

// LuhnValid reports whether d satisfies the IMEI Luhn check digit.
//
// A false result is worth recording as a device-quality finding but must not
// be used to reject traffic; see [ParseDeviceID].
func (d DeviceID) LuhnValid() bool {
	if !d.Valid() {
		return false
	}
	sum := 0
	// Walk right to left, doubling every second digit.
	for i := imeiLength - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if (imeiLength-i)%2 == 0 {
			if n *= 2; n > 9 {
				n -= 9
			}
		}
		sum += n
	}
	return sum%10 == 0
}

// TenantID scopes data to a fleet operator.
//
// The platform runs single-tenant in practice today. This type exists from the
// first schema so that isolating tenants later is a policy change rather than a
// migration across every table, query and API surface in a live system.
type TenantID string

// ParseTenantID validates s as a tenant identifier.
func ParseTenantID(s string) (TenantID, error) {
	if s == "" {
		return "", fmt.Errorf("%w: empty", ErrInvalidTenantID)
	}
	if len(s) > 64 {
		return "", fmt.Errorf("%w: %d bytes exceeds 64", ErrInvalidTenantID, len(s))
	}
	return TenantID(s), nil
}

// String implements [fmt.Stringer].
func (t TenantID) String() string { return string(t) }

// ChannelRole identifies a camera by what it looks at, not by its wire number.
//
// JT/T 1078 addresses cameras by logical channel number, but no requirement
// document states which number is which camera, and the Front+Rear document
// contradicts itself by calling the front camera "driver-view" in its scope
// section and "windshield, 160-170 degrees" in its specification table.
// Channel numbering is therefore vendor-defined configuration, resolved by the
// device profile. Everything above the decoder speaks in roles.
type ChannelRole uint8

// Camera roles.
const (
	ChannelRoleUnspecified ChannelRole = iota
	// ChannelRoleFront is the road-facing camera. Present on all variants.
	ChannelRoleFront
	// ChannelRoleRear is the external rear camera. Front+Rear variant only.
	ChannelRoleRear
	// ChannelRoleCabin is the driver-facing camera. Front+Cabin variant only.
	ChannelRoleCabin
)

var channelRoleNames = [...]string{
	ChannelRoleUnspecified: nameUnspecified,
	ChannelRoleFront:       "front",
	ChannelRoleRear:        "rear",
	ChannelRoleCabin:       "cabin",
}

// String implements [fmt.Stringer].
func (r ChannelRole) String() string {
	if int(r) >= len(channelRoleNames) {
		return fmt.Sprintf("ChannelRole(%d)", uint8(r))
	}
	return channelRoleNames[r]
}

// Valid reports whether r is a defined, non-zero camera role.
func (r ChannelRole) Valid() bool {
	return r > ChannelRoleUnspecified && int(r) < len(channelRoleNames)
}

// Variant is a device model family. Each variant has a different channel
// count and a different capability set; see the device profile.
type Variant uint8

// Device variants, matching the three requirement documents.
const (
	VariantUnspecified Variant = iota
	// VariantFront is the single-channel road-view dashcam.
	VariantFront
	// VariantFrontRear adds an external IP67 rear camera on a 6-8 m cable.
	VariantFrontRear
	// VariantFrontCabin adds a driver-facing cabin camera with IR.
	VariantFrontCabin
)

var variantNames = [...]string{
	VariantUnspecified: nameUnspecified,
	VariantFront:       "front",
	VariantFrontRear:   "front_rear",
	VariantFrontCabin:  "front_cabin",
}

// String implements [fmt.Stringer].
func (v Variant) String() string {
	if int(v) >= len(variantNames) {
		return fmt.Sprintf("Variant(%d)", uint8(v))
	}
	return variantNames[v]
}

// Valid reports whether v is a defined, non-zero variant.
func (v Variant) Valid() bool {
	return v > VariantUnspecified && int(v) < len(variantNames)
}

// nameUnspecified is the rendered form of every enum's zero value. Hoisted so
// the string exists once rather than in each name table.
const nameUnspecified = "unspecified"
