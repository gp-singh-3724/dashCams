package profile_test

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/dashcams/platform/jt-protocol/profile"
)

// matched builds a valid profile with the given id and match rules, plus its
// compiled form, ready to hand to NewResolver.
func matched(t *testing.T, id string, m profile.Match) (profile.Profile, *profile.Compiled) {
	t.Helper()
	p := validProfile()
	p.ID = id
	p.Match = m
	c, err := profile.Compile(p)
	if err != nil {
		t.Fatalf("compile %s: %v", id, err)
	}
	return p, c
}

// newResolver builds a resolver from id/match pairs in a stable order.
func newResolver(t *testing.T, fallback *profile.Compiled, pairs ...struct {
	id    string
	match profile.Match
},
) *profile.Resolver {
	t.Helper()
	profiles := make([]profile.Profile, 0, len(pairs))
	compiled := make([]*profile.Compiled, 0, len(pairs))
	for _, pr := range pairs {
		p, c := matched(t, pr.id, pr.match)
		profiles = append(profiles, p)
		compiled = append(compiled, c)
	}
	r, err := profile.NewResolver(profiles, compiled, fallback)
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	return r
}

// rule is one profile's identity and match block, for table construction.
type rule = struct {
	id    string
	match profile.Match
}

// TestNewResolverRejectsBadInput pins the two ways resolver construction fails.
// Both happen at start-up, which is the only safe place: a resolver that failed
// to compile a pattern at bind time would fall through to the wrong profile.
func TestNewResolverRejectsBadInput(t *testing.T) {
	t.Parallel()

	t.Run("mismatched_slice_lengths", func(t *testing.T) {
		t.Parallel()
		p, c := matched(t, "test/a", profile.Match{IMEIPrefix: []string{"86"}})
		r, err := profile.NewResolver([]profile.Profile{p, p}, []*profile.Compiled{c}, nil)
		if err == nil {
			t.Fatal("NewResolver accepted two profiles with one compiled form")
		}
		if r != nil {
			t.Error("NewResolver returned a resolver alongside an error")
		}
	})

	t.Run("uncompilable_firmware_pattern", func(t *testing.T) {
		t.Parallel()
		// An invalid pattern must fail loudly at start-up. Treating it as
		// "matches nothing" would silently drop a whole firmware revision onto
		// the fallback profile.
		p, c := matched(t, "test/bad-pattern", profile.Match{FirmwarePattern: "^(unclosed"})
		r, err := profile.NewResolver([]profile.Profile{p}, []*profile.Compiled{c}, nil)
		if !errors.Is(err, profile.ErrBadPattern) {
			t.Fatalf("err = %v, want ErrBadPattern", err)
		}
		if r != nil {
			t.Error("NewResolver returned a resolver alongside an error")
		}
		if !strings.Contains(err.Error(), "test/bad-pattern") {
			t.Errorf("err = %v, want it to name the offending profile", err)
		}
	})

	t.Run("empty_resolver_is_legal", func(t *testing.T) {
		t.Parallel()
		r, err := profile.NewResolver(nil, nil, nil)
		if err != nil {
			t.Fatalf("NewResolver: %v", err)
		}
		if _, rerr := r.Resolve(profile.Attributes{IMEI: "861234567890123"}); !errors.Is(rerr, profile.ErrNoMatch) {
			t.Errorf("err = %v, want ErrNoMatch", rerr)
		}
	})
}

// TestEmptyIMEIPrefixCapturesNothing pins the resolver invariant that a
// profile declaring nothing matches nothing, against the one input that used
// to break it.
//
// strings.HasPrefix(imei, "") is true for every device alive, so a single
// empty entry bound the ENTIRE fleet to one vendor's profile at specificity
// zero. It fails in the silent direction: every device still decodes, just
// under the wrong bindings, wrong timezone and wrong alarm map.
//
// Compilation now refuses an empty entry, so the rule is enforced twice. This
// test reaches past the compiler deliberately — the resolver is handed match
// rules by callers that build them in code (the conformance harness, the
// simulator), and the invariant has to hold for them too.
func TestEmptyIMEIPrefixCapturesNothing(t *testing.T) {
	t.Parallel()

	// Compile a legitimate profile, then hand NewResolver the corrupted match
	// block alongside it: the compiler is not the unit under test here.
	sound, compiled := matched(t, "test/vendor", profile.Match{IMEIPrefix: []string{"8611"}})

	tests := []struct {
		name    string
		prefix  []string
		imei    string
		wantHit bool
	}{
		{name: "only_an_empty_prefix", prefix: []string{""}, imei: "861234567890123"},
		{
			name: "empty_prefix_beside_a_real_one", prefix: []string{"", "8611"},
			imei: "861134567890123", wantHit: true,
		},
		{name: "empty_prefix_beside_a_missing_one", prefix: []string{"", "8611"}, imei: "869999999999999"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			p := sound
			p.Match = profile.Match{IMEIPrefix: tt.prefix}
			r, err := profile.NewResolver([]profile.Profile{p}, []*profile.Compiled{compiled}, nil)
			if err != nil {
				t.Fatalf("NewResolver: %v", err)
			}

			got, rerr := r.Resolve(profile.Attributes{IMEI: tt.imei})
			switch {
			case tt.wantHit && rerr != nil:
				t.Fatalf("Resolve = %v, want the profile to match on its real prefix", rerr)
			case !tt.wantHit && rerr == nil:
				t.Fatalf("Resolve matched %q on an empty prefix; an empty match must capture nothing", got.ID)
			case !tt.wantHit && !errors.Is(rerr, profile.ErrNoMatch):
				t.Fatalf("Resolve err = %v, want ErrNoMatch", rerr)
			}
		})
	}
}

// TestResolveMatchCriteria pins each criterion independently. A device asserts
// these facts about itself in its registration message, so resolution only
// decides how to interpret bytes — never what the device is allowed to do.
func TestResolveMatchCriteria(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		match   profile.Match
		attrs   profile.Attributes
		wantHit bool
		why     string
	}{
		{
			name:    "imei_prefix_hit",
			match:   profile.Match{IMEIPrefix: []string{"8611", "8612"}},
			attrs:   profile.Attributes{IMEI: "861234567890123"},
			wantHit: true,
			why:     "the second listed prefix matches",
		},
		{
			name:  "imei_prefix_miss",
			match: profile.Match{IMEIPrefix: []string{"8611"}},
			attrs: profile.Attributes{IMEI: "869999999999999"},
			why:   "no listed prefix matches",
		},
		{
			name:    "manufacturer_is_case_insensitive",
			match:   profile.Match{ManufacturerID: []string{"ACME"}},
			attrs:   profile.Attributes{ManufacturerID: "acme"},
			wantHit: true,
			why:     "vendors are inconsistent about the case they report",
		},
		{
			name:  "manufacturer_miss",
			match: profile.Match{ManufacturerID: []string{"ACME"}},
			attrs: profile.Attributes{ManufacturerID: "OTHER"},
			why:   "a different manufacturer",
		},
		{
			name:    "model_trailing_glob",
			match:   profile.Match{TerminalModel: []string{"DC-FC*"}},
			attrs:   profile.Attributes{TerminalModel: "DC-FC200"},
			wantHit: true,
			why:     "a trailing asterisk covers a model family",
		},
		{
			name:    "model_glob_matches_the_bare_prefix",
			match:   profile.Match{TerminalModel: []string{"DC-FC*"}},
			attrs:   profile.Attributes{TerminalModel: "DC-FC"},
			wantHit: true,
			why:     "the asterisk may cover nothing at all",
		},
		{
			name:  "model_glob_miss",
			match: profile.Match{TerminalModel: []string{"DC-FC*"}},
			attrs: profile.Attributes{TerminalModel: "DC-FR200"},
			why:   "a different model family",
		},
		{
			name:    "model_exact_is_case_insensitive",
			match:   profile.Match{TerminalModel: []string{"DC-FC200"}},
			attrs:   profile.Attributes{TerminalModel: "dc-fc200"},
			wantHit: true,
			why:     "an exact rule still tolerates reported case",
		},
		{
			name:  "model_exact_miss_falls_through_the_whole_list",
			match: profile.Match{TerminalModel: []string{"DC-FC200", "DC-FC300"}},
			attrs: profile.Attributes{TerminalModel: "DC-FC400"},
			why:   "every listed model is checked before giving up",
		},
		{
			name:    "firmware_regex_hit",
			match:   profile.Match{FirmwarePattern: `^V1\.[0-9]+`},
			attrs:   profile.Attributes{Firmware: "V1.24-build7"},
			wantHit: true,
			why:     "a firmware revision family",
		},
		{
			name:  "firmware_regex_miss",
			match: profile.Match{FirmwarePattern: `^V1\.`},
			attrs: profile.Attributes{Firmware: "V2.00"},
			why:   "a different firmware major version",
		},
		{
			// A profile that declares nothing must capture nothing, or an empty
			// match block would silently swallow the whole fleet.
			name:  "empty_match_block_matches_nothing",
			match: profile.Match{},
			attrs: profile.Attributes{IMEI: "861234567890123", ManufacturerID: "ACME"},
			why:   "declaring nothing is not the same as matching everything",
		},
		{
			// Every declared criterion must hold, not just one.
			name: "all_declared_criteria_must_hold",
			match: profile.Match{
				IMEIPrefix:     []string{"8611"},
				ManufacturerID: []string{"ACME"},
			},
			attrs: profile.Attributes{IMEI: "861234567890123", ManufacturerID: "OTHER"},
			why:   "the manufacturer contradicts the IMEI prefix",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := newResolver(t, nil, rule{id: "test/candidate", match: tt.match})

			got, err := r.Resolve(tt.attrs)
			if !tt.wantHit {
				if !errors.Is(err, profile.ErrNoMatch) {
					t.Fatalf("err = %v, want ErrNoMatch (%s)", err, tt.why)
				}
				if got != nil {
					t.Error("Resolve returned a profile alongside ErrNoMatch")
				}
				return
			}
			if err != nil {
				t.Fatalf("Resolve: %v (%s)", err, tt.why)
			}
			if got.ID != "test/candidate" {
				t.Errorf("resolved %q, want test/candidate", got.ID)
			}
		})
	}
}

// TestResolveMostSpecificWins pins the ordering rule. A firmware-specific
// profile must beat a manufacturer-wide one, or a device with a known
// deviation would be decoded by the generic profile that does not know about it.
func TestResolveMostSpecificWins(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		rules []rule
		attrs profile.Attributes
		want  string
		why   string
	}{
		{
			name: "more_criteria_beats_fewer",
			rules: []rule{
				{id: "test/broad", match: profile.Match{ManufacturerID: []string{"ACME"}}},
				{id: "test/narrow", match: profile.Match{
					ManufacturerID: []string{"ACME"},
					TerminalModel:  []string{"DC-FC*"},
				}},
			},
			attrs: profile.Attributes{ManufacturerID: "ACME", TerminalModel: "DC-FC200"},
			want:  "test/narrow",
			why:   "two matched criteria outrank one",
		},
		{
			name: "firmware_pattern_adds_specificity",
			rules: []rule{
				{id: "test/model", match: profile.Match{TerminalModel: []string{"DC-FC*"}}},
				{id: "test/firmware", match: profile.Match{
					TerminalModel:   []string{"DC-FC*"},
					FirmwarePattern: `^V1\.`,
				}},
			},
			attrs: profile.Attributes{TerminalModel: "DC-FC200", Firmware: "V1.24"},
			want:  "test/firmware",
			why:   "a firmware revision profile knows deviations the model profile does not",
		},
		{
			// A fifteen-digit prefix is a statement about one device; a
			// four-digit one is a statement about a manufacturer.
			name: "longer_imei_prefix_breaks_a_tie",
			rules: []rule{
				{id: "test/manufacturer", match: profile.Match{IMEIPrefix: []string{"8612"}}},
				{id: "test/one-device", match: profile.Match{IMEIPrefix: []string{"861234567890123"}}},
			},
			attrs: profile.Attributes{IMEI: "861234567890123"},
			want:  "test/one-device",
			why:   "the longer prefix names the individual unit",
		},
		{
			name: "longest_prefix_within_one_profile_is_the_one_that_counts",
			rules: []rule{
				{id: "test/short", match: profile.Match{IMEIPrefix: []string{"8612"}}},
				{id: "test/long", match: profile.Match{IMEIPrefix: []string{"86", "8612345"}}},
			},
			attrs: profile.Attributes{IMEI: "861234567890123"},
			want:  "test/long",
			why:   "a profile is credited with its longest matching prefix, not its first",
		},
		{
			name: "a_non_matching_profile_never_wins",
			rules: []rule{
				{id: "test/wrong", match: profile.Match{
					IMEIPrefix:     []string{"8611"},
					ManufacturerID: []string{"ACME"},
					TerminalModel:  []string{"DC-FC*"},
				}},
				{id: "test/right", match: profile.Match{IMEIPrefix: []string{"8611"}}},
			},
			attrs: profile.Attributes{IMEI: "861100000000000", ManufacturerID: "OTHER"},
			want:  "test/right",
			why:   "specificity only counts among profiles that actually match",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := newResolver(t, nil, tt.rules...)
			got, err := r.Resolve(tt.attrs)
			if err != nil {
				t.Fatalf("Resolve: %v (%s)", err, tt.why)
			}
			if got.ID != tt.want {
				t.Errorf("resolved %q, want %q (%s)", got.ID, tt.want, tt.why)
			}
		})
	}
}

// TestResolveOrderIndependence pins that the answer does not depend on the
// order profiles were registered in. If it did, a start-up reordering — a
// directory listing, a map iteration upstream — would silently rebind devices.
func TestResolveOrderIndependence(t *testing.T) {
	t.Parallel()

	broad := rule{id: "test/broad", match: profile.Match{ManufacturerID: []string{"ACME"}}}
	narrow := rule{id: "test/narrow", match: profile.Match{
		ManufacturerID: []string{"ACME"},
		TerminalModel:  []string{"DC-FC*"},
	}}
	attrs := profile.Attributes{ManufacturerID: "ACME", TerminalModel: "DC-FC200"}

	for _, order := range [][]rule{{broad, narrow}, {narrow, broad}} {
		r := newResolver(t, nil, order...)
		got, err := r.Resolve(attrs)
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if got.ID != "test/narrow" {
			t.Errorf("registration order %v/%v resolved %q, want test/narrow",
				order[0].id, order[1].id, got.ID)
		}
	}
}

// TestResolveAmbiguousMatchIsAnError is the most consequential test in this
// package. Two profiles matching with identical specificity is a genuine
// authoring mistake, and binding a device to an arbitrary one of them would
// silently misdecode every frame it ever sends — a failure that looks exactly
// like a device fault and would be investigated as one for weeks.
func TestResolveAmbiguousMatchIsAnError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		rules []rule
		attrs profile.Attributes
	}{
		{
			name: "same_criterion_same_prefix_length",
			rules: []rule{
				{id: "test/left", match: profile.Match{IMEIPrefix: []string{"8612"}}},
				{id: "test/right", match: profile.Match{IMEIPrefix: []string{"8612"}}},
			},
			attrs: profile.Attributes{IMEI: "861234567890123"},
		},
		{
			name: "different_criteria_equal_count",
			rules: []rule{
				{id: "test/by-manufacturer", match: profile.Match{ManufacturerID: []string{"ACME"}}},
				{id: "test/by-model", match: profile.Match{TerminalModel: []string{"DC-FC*"}}},
			},
			attrs: profile.Attributes{ManufacturerID: "ACME", TerminalModel: "DC-FC200"},
		},
		{
			name: "equal_prefix_lengths_from_different_lists",
			rules: []rule{
				{id: "test/a", match: profile.Match{IMEIPrefix: []string{"8612345"}}},
				{id: "test/b", match: profile.Match{IMEIPrefix: []string{"86", "8612345"}}},
			},
			attrs: profile.Attributes{IMEI: "861234567890123"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// The fallback must not rescue an ambiguity: an ambiguous match is
			// a mistake to fix, not a device to decode permissively.
			_, fallback := matched(t, "test/fallback", profile.Match{})
			r := newResolver(t, fallback, tt.rules...)

			got, err := r.Resolve(tt.attrs)
			if !errors.Is(err, profile.ErrAmbiguousMatch) {
				t.Fatalf("err = %v, want ErrAmbiguousMatch", err)
			}
			if got != nil {
				t.Fatalf("Resolve picked %q from an ambiguous match; every frame from this device would be misdecoded", got.ID)
			}
			// The operator has to know which two documents to reconcile.
			msg := err.Error()
			if !strings.Contains(msg, tt.rules[0].id) || !strings.Contains(msg, tt.rules[1].id) {
				t.Errorf("err = %v, want it to name both colliding profiles", err)
			}
		})
	}
}

// TestResolveFallback pins the bootstrap path. An unrecognised device must
// still be decoded and recorded rather than dropped: that is how a new device
// family is discovered at all.
func TestResolveFallback(t *testing.T) {
	t.Parallel()

	_, fallback := matched(t, "baseline/probe", profile.Match{})

	t.Run("used_when_nothing_matches", func(t *testing.T) {
		t.Parallel()
		r := newResolver(t, fallback, rule{id: "test/acme", match: profile.Match{ManufacturerID: []string{"ACME"}}})
		got, err := r.Resolve(profile.Attributes{ManufacturerID: "UNKNOWN"})
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if got.ID != "baseline/probe" {
			t.Errorf("resolved %q, want the fallback", got.ID)
		}
	})

	t.Run("never_preferred_over_a_real_match", func(t *testing.T) {
		t.Parallel()
		r := newResolver(t, fallback, rule{id: "test/acme", match: profile.Match{ManufacturerID: []string{"ACME"}}})
		got, err := r.Resolve(profile.Attributes{ManufacturerID: "ACME"})
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if got.ID != "test/acme" {
			t.Errorf("resolved %q, want the matching profile rather than the fallback", got.ID)
		}
	})

	t.Run("without_a_fallback_the_session_is_an_error", func(t *testing.T) {
		t.Parallel()
		r := newResolver(t, nil, rule{id: "test/acme", match: profile.Match{ManufacturerID: []string{"ACME"}}})
		got, err := r.Resolve(profile.Attributes{
			IMEI: "869999999999999", ManufacturerID: "UNKNOWN", TerminalModel: "XX-1",
		})
		if !errors.Is(err, profile.ErrNoMatch) {
			t.Fatalf("err = %v, want ErrNoMatch", err)
		}
		if got != nil {
			t.Error("Resolve returned a profile alongside ErrNoMatch")
		}
		// The error must carry the asserted identity so the operator can author
		// a profile for whatever just connected.
		for _, want := range []string{"869999999999999", "UNKNOWN", "XX-1"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("err = %v, want it to quote %q", err, want)
			}
		}
	})
}

// TestResolveIsSafeForConcurrentUse pins the documented contract: a Resolver is
// built once at start-up and read by every session thereafter. The race
// detector does the asserting.
func TestResolveIsSafeForConcurrentUse(t *testing.T) {
	t.Parallel()

	_, fallback := matched(t, "baseline/probe", profile.Match{})
	r := newResolver(t, fallback,
		rule{id: "test/acme", match: profile.Match{ManufacturerID: []string{"ACME"}}},
		rule{id: "test/model", match: profile.Match{TerminalModel: []string{"DC-FR*"}}},
	)

	attrs := []profile.Attributes{
		{ManufacturerID: "ACME"},
		{TerminalModel: "DC-FR200"},
		{IMEI: "869999999999999"},
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				for _, a := range attrs {
					if _, err := r.Resolve(a); err != nil {
						t.Errorf("Resolve(%+v): %v", a, err)
						return
					}
				}
			}
		}()
	}
	wg.Wait()
}
