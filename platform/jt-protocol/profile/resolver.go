package profile

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/dashcams/platform/jt-protocol/canonical"
)

// Resolution errors.
var (
	// ErrNoMatch indicates no registered profile matched the session.
	ErrNoMatch = errors.New("profile: no profile matches")

	// ErrAmbiguousMatch indicates two profiles matched with equal specificity.
	// It is deliberately an error: binding a device to an arbitrary one of two
	// equally plausible profiles would silently misdecode every frame it ever
	// sends, and the misdecode would look like a device fault.
	ErrAmbiguousMatch = errors.New("profile: ambiguous profile match")

	// ErrBadPattern indicates a firmware match pattern that is not a valid
	// regular expression.
	ErrBadPattern = errors.New("profile: invalid firmware pattern")
)

// Attributes are the identifying facts known about a session at bind time.
//
// They come from the registration message, so nothing here is trustworthy
// before authentication: a device asserts its own identity. Profile resolution
// only decides how to interpret bytes, never what a device is permitted to do.
type Attributes struct {
	IMEI           string
	ManufacturerID string
	TerminalModel  string
	Firmware       string
}

// entry is a compiled profile plus the match rules it was authored with.
type entry struct {
	compiled *Compiled
	match    Match
	firmware *regexp.Regexp
}

// Resolver binds sessions to compiled profiles.
//
// A Resolver is safe for concurrent use once built. Build it at start-up and
// treat it as immutable.
type Resolver struct {
	entries  []entry
	fallback *Compiled
}

// ByID returns the compiled profile with the given identifier.
//
// This exists so that a profile binding can be RECALLED rather than
// re-derived. A JT/T 808 device sends its manufacturer and model exactly once,
// in the registration message it will never send again — so on every
// reconnection, and for the whole fleet after any platform restart, the
// attributes [Resolver.Resolve] matches on are simply not available. Without a
// way to look a profile up by the identifier that was recorded the first time,
// a device silently falls back to the bootstrap profile and every vendor TLV it
// sends is reported as unknown.
func (r *Resolver) ByID(id string) (*Compiled, bool) {
	if id == "" {
		return nil, false
	}
	for _, e := range r.entries {
		if e.compiled != nil && e.compiled.ID == id {
			return e.compiled, true
		}
	}
	if r.fallback != nil && r.fallback.ID == id {
		return r.fallback, true
	}
	return nil, false
}

// NewResolver compiles match rules for the supplied profiles.
//
// Each pair associates an authored profile's match rules with its compiled
// form. The fallback, when non-nil, is returned for sessions nothing matches —
// it should be the permissive bootstrap profile, so that an unrecognised
// device is still decoded and recorded rather than dropped.
func NewResolver(profiles []Profile, compiled []*Compiled, fallback *Compiled) (*Resolver, error) {
	if len(profiles) != len(compiled) {
		return nil, fmt.Errorf("profile: %d profiles but %d compiled", len(profiles), len(compiled))
	}

	r := &Resolver{entries: make([]entry, 0, len(profiles)), fallback: fallback}
	for i, p := range profiles {
		e := entry{compiled: compiled[i], match: p.Match}
		if p.Match.FirmwarePattern != "" {
			re, err := regexp.Compile(p.Match.FirmwarePattern)
			if err != nil {
				return nil, fmt.Errorf("%w: profile %q: %w", ErrBadPattern, p.ID, err)
			}
			e.firmware = re
		}
		r.entries = append(r.entries, e)
	}
	return r, nil
}

// Resolve returns the profile for a session.
//
// The most specific match wins. Specificity is the number of distinct criteria
// a profile matched on, with a longer IMEI prefix breaking ties between
// profiles that matched on the same number of criteria — a fifteen-digit
// prefix is a statement about one device, a four-digit one about a
// manufacturer. Two profiles matching with identical specificity is
// [ErrAmbiguousMatch], never a coin flip.
func (r *Resolver) Resolve(a Attributes) (*Compiled, error) {
	type scored struct {
		e      entry
		score  int
		prefix int
	}

	var hits []scored
	for _, e := range r.entries {
		score, prefixLen, ok := matchScore(e, a)
		if !ok {
			continue
		}
		hits = append(hits, scored{e: e, score: score, prefix: prefixLen})
	}

	if len(hits) == 0 {
		if r.fallback != nil {
			return r.fallback, nil
		}
		return nil, fmt.Errorf("%w: imei %q manufacturer %q model %q",
			ErrNoMatch, a.IMEI, a.ManufacturerID, a.TerminalModel)
	}

	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].prefix > hits[j].prefix
	})

	if len(hits) > 1 &&
		hits[0].score == hits[1].score &&
		hits[0].prefix == hits[1].prefix {
		return nil, fmt.Errorf("%w: %q and %q both match imei %q at specificity %d",
			ErrAmbiguousMatch, hits[0].e.compiled.ID, hits[1].e.compiled.ID, a.IMEI, hits[0].score)
	}

	return hits[0].e.compiled, nil
}

// matchScore reports whether e matches a, how many criteria it matched on, and
// the length of the matching IMEI prefix.
//
// A criterion with no rules is not a match and does not score: a profile that
// declares nothing matches nothing, so an empty match block cannot accidentally
// capture the whole fleet.
func matchScore(e entry, a Attributes) (score, prefixLen int, ok bool) {
	var declared int

	if n := len(e.match.IMEIPrefix); n > 0 {
		declared++
		best := -1
		for _, p := range e.match.IMEIPrefix {
			// An empty prefix is skipped rather than matched. HasPrefix(x, "")
			// is true for every string, so honouring one would bind the whole
			// fleet to this profile at prefix length 0 — the opposite of the
			// invariant above, and invisible because every device still
			// decodes, just under the wrong bindings. Validation refuses an
			// empty entry at load; this keeps the invariant true for a Match
			// built in code, which is how the resolver is normally tested.
			if p == "" {
				continue
			}
			if strings.HasPrefix(a.IMEI, p) && len(p) > best {
				best = len(p)
			}
		}
		if best < 0 {
			return 0, 0, false
		}
		score++
		prefixLen = best
	}

	if len(e.match.ManufacturerID) > 0 {
		declared++
		if !containsFold(e.match.ManufacturerID, a.ManufacturerID) {
			return 0, 0, false
		}
		score++
	}

	if len(e.match.TerminalModel) > 0 {
		declared++
		if !matchesAnyGlob(e.match.TerminalModel, a.TerminalModel) {
			return 0, 0, false
		}
		score++
	}

	if e.firmware != nil {
		declared++
		if !e.firmware.MatchString(a.Firmware) {
			return 0, 0, false
		}
		score++
	}

	if declared == 0 {
		return 0, 0, false
	}
	return score, prefixLen, true
}

func containsFold(list []string, want string) bool {
	for _, s := range list {
		if strings.EqualFold(s, want) {
			return true
		}
	}
	return false
}

// matchesAnyGlob supports a single trailing asterisk, which is all the model
// rules in practice need and keeps the matching predictable.
func matchesAnyGlob(patterns []string, s string) bool {
	for _, p := range patterns {
		if strings.HasSuffix(p, "*") {
			// Case-insensitive, matching the literal branch below. A vendor
			// that reports "dc-fr200" where the profile says "DC-FR*" is the
			// same device; letting the two branches disagree meant a device
			// silently fell back to the bootstrap profile and had every one of
			// its vendor TLVs reported as unknown.
			prefix := strings.TrimSuffix(p, "*")
			if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
				return true
			}
			continue
		}
		if strings.EqualFold(p, s) {
			return true
		}
	}
	return false
}

// Gap is one binding a profile does not supply.
type Gap struct {
	// Command is the canonical command with no usable binding, or
	// [canonical.CommandKindUnspecified] for a non-command gap.
	Command canonical.CommandKind
	// Area names the gap for a non-command binding, for example
	// "media.terminalIdWidth".
	Area string
	// Reason is the profile author's stated explanation, empty when the
	// binding is simply absent.
	Reason string
}

// GapReport lists everything this profile leaves unresolved.
//
// It is a commercial artefact as much as a technical one: run against a vendor
// profile it produces the exact list of protocol bindings the vendor has never
// documented, which is the same list that belongs in a transfer-agreement
// annexure. Because compilation refuses a profile that leaves a command
// unmentioned, the report is exhaustive rather than best-effort.
func (c *Compiled) GapReport() []Gap {
	var gaps []Gap

	for _, k := range smsCommandSet {
		if _, ok := c.msgIDForCommand[k]; ok {
			continue
		}
		s, ok := c.smsForCommand[k]
		if ok && !s.Unsupported {
			continue
		}
		gaps = append(gaps, Gap{Command: k, Reason: s.Reason})
	}

	// The media terminal-identifier width is the binding most likely to be
	// wrong and most damaging when it is: the wrong choice desynchronises the
	// media parser on the first packet.
	if c.Media.TerminalIDWidth == MediaIDWidthProbe || c.Media.TerminalIDWidth == "" {
		gaps = append(gaps, Gap{
			Area:   "media.terminalIdWidth",
			Reason: "unresolved; must be measured from a capture rather than assumed",
		})
	}

	// A profile that states no zone decodes at UTC. That is the safe default,
	// not a resolved binding: the vendor has still never said what zone its
	// timestamps carry, so it belongs in the list of things they have not
	// documented.
	if c.Transport.Timezone == "" {
		gaps = append(gaps, Gap{
			Area:   "transport.bcdTimezone",
			Reason: "unstated; timestamps decode at UTC until the zone is measured from a capture",
		})
	}

	if c.Transport.HeaderDialect == DialectAuto {
		gaps = append(gaps, Gap{
			Area:   "transport.headerDialect",
			Reason: "auto-detected; the vendor has not stated which edition the firmware speaks",
		})
	}

	if len(c.alarmByBit) == 0 {
		gaps = append(gaps, Gap{
			Area:   "alarms.statusWord",
			Reason: "no alarm bit mapping supplied; alarms cannot be interpreted",
		})
	}

	return gaps
}
