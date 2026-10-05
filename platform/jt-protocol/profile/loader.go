package profile

import (
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"
)

// Loading errors.
var (
	// ErrMalformedDocument indicates YAML that does not parse or does not
	// match the schema.
	ErrMalformedDocument = errors.New("profile: malformed document")

	// ErrUnknownSchema indicates an apiVersion this package does not know.
	ErrUnknownSchema = errors.New("profile: unknown apiVersion")

	// ErrMissingParent indicates an extends target the source could not supply.
	ErrMissingParent = errors.New("profile: parent profile not found")

	// ErrCyclicInheritance indicates an extends chain that loops.
	ErrCyclicInheritance = errors.New("profile: cyclic inheritance")
)

// maxInheritanceDepth bounds the extends chain. Profiles are meant to be at
// most baseline → vendor → firmware revision; anything deeper is a mistake.
const maxInheritanceDepth = 8

// Source supplies profile documents by name for inheritance resolution.
//
// It is an interface rather than a directory path because this package must
// not touch the filesystem: keeping it free of I/O is what lets it be fuzzed
// and reused unchanged by the simulator and the conformance harness. Callers
// supply a filesystem-backed, embedded, or in-memory implementation.
type Source interface {
	// Open returns the document named by an extends reference, for example
	// "baseline/jt808-2019".
	Open(name string) (io.ReadCloser, error)
}

// Load parses a single profile document without resolving inheritance.
func Load(r io.Reader) (Profile, error) {
	var p Profile
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true) // an unrecognised key is a typo, not a future feature
	if err := dec.Decode(&p); err != nil {
		return Profile{}, fmt.Errorf("%w: %w", ErrMalformedDocument, err)
	}
	if p.APIVersion != "" && p.APIVersion != SchemaVersion {
		return Profile{}, fmt.Errorf("%w: %q, want %q", ErrUnknownSchema, p.APIVersion, SchemaVersion)
	}
	return p, nil
}

// Resolve loads p's inheritance chain from src and returns the merged profile.
//
// Child values override parent values: maps merge key by key, slices replace
// wholesale, and a scalar overrides only when it is non-zero. Slices replace
// rather than concatenate because a vendor listing channels or extended alarms
// is describing that device completely, not adding to a baseline.
func Resolve(p Profile, src Source) (Profile, error) {
	chain := []Profile{p}
	seen := map[string]bool{p.ID: true}

	for cur := p; cur.Extends != ""; {
		if len(chain) > maxInheritanceDepth {
			return Profile{}, fmt.Errorf("%w: chain deeper than %d from %q",
				ErrCyclicInheritance, maxInheritanceDepth, p.ID)
		}

		name := cur.Extends
		rc, err := src.Open(name)
		if err != nil {
			return Profile{}, fmt.Errorf("%w: %q: %w", ErrMissingParent, name, err)
		}
		parent, err := Load(rc)
		closeErr := rc.Close()
		if err != nil {
			return Profile{}, fmt.Errorf("parent %q: %w", name, err)
		}
		if closeErr != nil {
			return Profile{}, fmt.Errorf("parent %q: %w", name, closeErr)
		}

		key := name
		if parent.ID != "" {
			key = parent.ID
		}
		if seen[key] {
			return Profile{}, fmt.Errorf("%w: %q revisited", ErrCyclicInheritance, key)
		}
		seen[key] = true

		chain = append(chain, parent)
		cur = parent
	}

	// Fold from the most distant ancestor down to the authored profile.
	out := chain[len(chain)-1]
	for i := len(chain) - 2; i >= 0; i-- {
		out = merge(out, chain[i])
	}
	// Identity always comes from the authored document, never an ancestor.
	out.ID = p.ID
	out.Version = p.Version
	out.Status = p.Status
	out.Extends = p.Extends
	return out, nil
}

// LoadAndCompile is the usual entry point: parse, resolve inheritance,
// validate, and compile in one step.
func LoadAndCompile(r io.Reader, src Source) (*Compiled, error) {
	p, err := Load(r)
	if err != nil {
		return nil, err
	}
	if src != nil && p.Extends != "" {
		if p, err = Resolve(p, src); err != nil {
			return nil, err
		}
	}
	return Compile(p)
}

// merge folds child over parent.
func merge(parent, child Profile) Profile {
	out := parent

	if child.APIVersion != "" {
		out.APIVersion = child.APIVersion
	}
	if child.Variant.Valid() {
		out.Variant = child.Variant
	}
	if child.UnknownPolicy != "" {
		out.UnknownPolicy = child.UnknownPolicy
	}

	out.Match = mergeMatch(parent.Match, child.Match)
	out.Transport = mergeTransport(parent.Transport, child.Transport)
	out.Media = mergeMedia(parent.Media, child.Media)
	out.Capabilities = mergeCapabilities(parent.Capabilities, child.Capabilities)
	out.SMS = mergeSMS(parent.SMS, child.SMS)

	out.Messages = Messages{
		Replies:  mergeMap(parent.Messages.Replies, child.Messages.Replies),
		Commands: mergeMap(parent.Messages.Commands, child.Messages.Commands),
		Vendor:   mergeMap(parent.Messages.Vendor, child.Messages.Vendor),
	}

	out.Alarms = Alarms{
		StatusWord: mergeMap(parent.Alarms.StatusWord, child.Alarms.StatusWord),
		Extended:   replaceSlice(parent.Alarms.Extended, child.Alarms.Extended),
	}
	out.Extras = mergeMap(parent.Extras, child.Extras)

	// Quirks accumulate: an inherited deviation does not stop being true
	// because a descendant profile observed additional ones.
	out.Quirks = append(append([]Quirk(nil), parent.Quirks...), child.Quirks...)

	return out
}

func mergeMatch(parent, child Match) Match {
	out := parent
	out.IMEIPrefix = replaceSlice(parent.IMEIPrefix, child.IMEIPrefix)
	out.ManufacturerID = replaceSlice(parent.ManufacturerID, child.ManufacturerID)
	out.TerminalModel = replaceSlice(parent.TerminalModel, child.TerminalModel)
	if child.FirmwarePattern != "" {
		out.FirmwarePattern = child.FirmwarePattern
	}
	return out
}

func mergeTransport(parent, child Transport) Transport {
	out := parent
	if child.HeaderDialect != "" {
		out.HeaderDialect = child.HeaderDialect
	}
	if child.TerminalIDWidth != 0 {
		out.TerminalIDWidth = child.TerminalIDWidth
	}
	if child.Timezone != "" {
		out.Timezone = child.Timezone
	}
	if child.MaxBodyLen != 0 {
		out.MaxBodyLen = child.MaxBodyLen
	}
	if child.Strings != "" {
		out.Strings = child.Strings
	}
	if child.HeartbeatInterval != 0 {
		out.HeartbeatInterval = child.HeartbeatInterval
	}
	if child.AuthRequired {
		out.AuthRequired = true
	}
	out.Subpackage = mergeSubpackage(parent.Subpackage, child.Subpackage)
	return out
}

func mergeSubpackage(parent, child Subpackage) Subpackage {
	out := parent
	if child.Key != "" {
		out.Key = child.Key
	}
	if child.TTL != 0 {
		out.TTL = child.TTL
	}
	if child.Retransmit {
		out.Retransmit = true
	}
	if child.MaxGroups != 0 {
		out.MaxGroups = child.MaxGroups
	}
	if child.MaxBytes != 0 {
		out.MaxBytes = child.MaxBytes
	}
	return out
}

func mergeMedia(parent, child Media) Media {
	out := parent
	if child.Network != "" {
		out.Network = child.Network
	}
	if child.Port != 0 {
		out.Port = child.Port
	}
	if child.TerminalIDWidth != "" {
		out.TerminalIDWidth = child.TerminalIDWidth
	}
	if child.MaxBodyBytes != 0 {
		out.MaxBodyBytes = child.MaxBodyBytes
	}
	out.PayloadTypes = mergeMap(parent.PayloadTypes, child.PayloadTypes)
	out.Channels = replaceSlice(parent.Channels, child.Channels)
	return out
}

func mergeCapabilities(parent, child Capabilities) Capabilities {
	out := parent
	if child.Channels != 0 {
		out.Channels = child.Channels
	}
	// Booleans only ever turn on by inheritance. A profile that must switch an
	// inherited capability off states it as an explicit unsupported command or
	// a distinct baseline, so that "off" is never a silent default.
	out.CabinPrivacy = parent.CabinPrivacy || child.CabinPrivacy
	out.WakeCommand = parent.WakeCommand || child.WakeCommand
	out.SecondaryServer = parent.SecondaryServer || child.SecondaryServer
	out.SOSInput = parent.SOSInput || child.SOSInput
	out.SnapshotTrigger = parent.SnapshotTrigger || child.SnapshotTrigger
	out.DMSStatus = parent.DMSStatus || child.DMSStatus
	out.StorageHealthUnsolicited = parent.StorageHealthUnsolicited || child.StorageHealthUnsolicited
	out.Codecs = replaceSlice(parent.Codecs, child.Codecs)
	if child.BitrateMinKbps != 0 {
		out.BitrateMinKbps = child.BitrateMinKbps
	}
	if child.BitrateMaxKbps != 0 {
		out.BitrateMaxKbps = child.BitrateMaxKbps
	}
	if child.SnapshotIntervalMin != 0 {
		out.SnapshotIntervalMin = child.SnapshotIntervalMin
	}
	if child.SnapshotIntervalMax != 0 {
		out.SnapshotIntervalMax = child.SnapshotIntervalMax
	}
	return out
}

func mergeSMS(parent, child SMS) SMS {
	out := parent
	if child.Provider != "" {
		out.Provider = child.Provider
	}
	if child.RateLimit != 0 {
		out.RateLimit = child.RateLimit
	}
	if child.Syntax.Template != "" {
		out.Syntax.Template = child.Syntax.Template
	}
	if child.Syntax.ArgSeparator != "" {
		out.Syntax.ArgSeparator = child.Syntax.ArgSeparator
	}
	if child.Syntax.ResponsePattern != "" {
		out.Syntax.ResponsePattern = child.Syntax.ResponsePattern
	}
	if child.Syntax.RequiresPassword {
		out.Syntax.RequiresPassword = true
	}
	out.Commands = mergeMap(parent.Commands, child.Commands)
	return out
}

// mergeMap returns a new map with child's entries laid over parent's.
func mergeMap[K comparable, V any](parent, child map[K]V) map[K]V {
	if parent == nil && child == nil {
		return nil
	}
	out := make(map[K]V, len(parent)+len(child))
	for k, v := range parent {
		out[k] = v
	}
	for k, v := range child {
		out[k] = v
	}
	return out
}

// replaceSlice returns child when it is non-empty, otherwise parent. Slices
// replace rather than concatenate: a vendor listing channels is describing that
// device completely, not adding to a baseline's list.
func replaceSlice[T any](parent, child []T) []T {
	if len(child) > 0 {
		return append([]T(nil), child...)
	}
	if len(parent) == 0 {
		return nil
	}
	return append([]T(nil), parent...)
}
