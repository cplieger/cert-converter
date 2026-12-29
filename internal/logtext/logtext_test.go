package logtext_test

import (
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/cplieger/cert-converter/internal/logtext"
	"github.com/cplieger/go/textsafe/v2"
)

// TestMarker pins the exact wording. It is an operator's query key for a cut record
// and is shared by internal/convert and internal/process, so a silent change to it
// would break a log query in two packages at once.
func TestMarker(t *testing.T) {
	t.Parallel()
	if want := "...(truncated)"; logtext.Marker != want {
		t.Errorf("Marker = %q, want %q: the wording is an operator's log query key", logtext.Marker, want)
	}
}

// TestCapJoin_leaves_an_inventory_inside_the_budget_untouched pins the ordinary case:
// a list that fits is the plain comma join, unmarked, so the bound changes no
// operator's query key on a normal report.
func TestCapJoin_leaves_an_inventory_inside_the_budget_untouched(t *testing.T) {
	t.Parallel()
	names := []string{"example.com/fullchain.pfx", "héllo.crt", "日本語.pfx"}
	want := strings.Join(names, ",")
	if got := logtext.CapJoin(names, len(want)); got != want {
		t.Errorf("CapJoin(%q, %d) = %q, want the plain join %q", names, len(want), got, want)
	}
}

// TestCapJoin_sanitizes_every_name pins the gate inside the join: a name from an
// untrusted tree reaches the attribute rewritten exactly as Path rewrites it.
func TestCapJoin_sanitizes_every_name(t *testing.T) {
	t.Parallel()
	names := []string{"a\nb.crt", "c\u202ed.pfx", "e\xfff.pfx"}
	want := logtext.Path(strings.Join(names, ","))
	if got := logtext.CapJoin(names, 1024); got != want {
		t.Errorf("CapJoin(%q, 1024) = %q, want %q: every name passes the Path gate", names, got, want)
	}
}

// TestCapJoin_charges_the_marker_inside_the_budget pins the bound past the budget:
// the attribute is at most limit bytes WITH the marker, valid UTF-8, marked, and a
// prefix of the sanitized join. The names are three-byte runes and the limit is not a
// multiple of three, so the cut falls inside a rune and must back off.
func TestCapJoin_charges_the_marker_inside_the_budget(t *testing.T) {
	t.Parallel()
	const limit = 64
	names := []string{strings.Repeat("日", 10), strings.Repeat("→", 40)}

	got := logtext.CapJoin(names, limit)

	kept, ok := strings.CutSuffix(got, logtext.Marker)
	if !ok {
		t.Fatalf("CapJoin(%d-byte inventory, %d) = %q, want it marked with %q", len(strings.Join(names, ",")), limit, got, logtext.Marker)
	}
	if len(got) > limit {
		t.Errorf("CapJoin(..., %d) rendered %d bytes, want at most the limit: the marker is charged inside it", limit, len(got))
	}
	if !utf8.ValidString(got) {
		t.Errorf("CapJoin(..., %d) = %q, which is not valid UTF-8: the cut must back off to a rune start", limit, got)
	}
	if full := logtext.Path(strings.Join(names, ",")); !strings.HasPrefix(full, kept) {
		t.Errorf("CapJoin(..., %d) kept %q, want a prefix of the sanitized join", limit, kept)
	}
	if minKept := limit - len(logtext.Marker) - (utf8.UTFMax - 1); len(kept) < minKept {
		t.Errorf("CapJoin(..., %d) kept %d bytes, want at least %d: the rune backoff discards at most one rune", limit, len(kept), minKept)
	}
}

// TestPath_rewrites_the_unsafe_classes_and_leaves_ordinary_names_alone pins the gate
// every filesystem-derived log attribute in this app passes through, from the leaf's own
// side. The wiring — that the walk's emit sites actually reach it — is pinned end to end
// by internal/process's TestScannerRun_sanitizes_walk_supplied_names_in_log_attributes;
// this is the policy half.
//
// Both halves of the decision are asserted, because either one alone permits a wrong
// implementation: a hostile name must be REWRITTEN (an escaper or a truncator would
// satisfy "no unsafe rune survives" while changing every ordinary value too), and an
// ordinary name must come back BYTE-IDENTICAL (which is why adopting the gate moved no
// operator's existing log query key).
func TestPath_rewrites_the_unsafe_classes_and_leaves_ordinary_names_alone(t *testing.T) {
	t.Parallel()

	// Ordinary names: every shape /input and /output actually hold. None may change.
	for _, s := range []string{
		"", "example.com.crt", "example.com.pfx", "sub/dir/wildcard_example.com.pfx",
		"héllo.crt", "日本語.pfx", ".", "a b.crt",
	} {
		if got := logtext.Path(s); got != s {
			t.Errorf("Path(%q) = %q, want it byte-identical: an ordinary name is an operator's query key", s, got)
		}
	}

	// One case per class the policy names, so a hand-rolled subset (the drift textsafe
	// exists to prevent) fails here rather than in a later cycle.
	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{"LF would split a record in a sink that emits it raw", "a\nb.crt", "a b.crt"},
		{"CR would split a record in a sink that emits it raw", "a\rb.crt", "a b.crt"},
		{"C0 control", "a\x01b.crt", "a b.crt"},
		{"DEL", "a\x7fb.crt", "a b.crt"},
		{"C1 control introduces a terminal escape", "a\u0085b.crt", "a b.crt"},
		{"bidi control reorders the line", "a\u202eb.crt", "a b.crt"},
		{"line separator", "a\u2028b.crt", "a b.crt"},
		{"paragraph separator", "a\u2029b.crt", "a b.crt"},
	} {
		if got := logtext.Path(tc.in); got != tc.want {
			t.Errorf("Path(%q) = %q, want %q (%s)", tc.in, got, tc.want, tc.name)
		}
	}

	// Invalid UTF-8 becomes U+FFFD, so no attribute can carry a partial rune whose tail
	// bytes read as C1 controls on a non-UTF-8 terminal. Compared exactly rather than
	// merely validated: dropping the bad byte, or substituting any other valid rune,
	// would satisfy a validity-only check while losing the fact that a byte was there.
	if got, want := logtext.Path("a\xffb.crt"), "a\ufffdb.crt"; got != want {
		t.Errorf("Path(invalid UTF-8) = %q, want %q: the bad byte is REPLACED, not dropped", got, want)
	}
}

// TestCapJoin_caps_before_it_sanitizes pins the order textsafe's Budget exists for:
// each name is cut to the budget's remaining RAW bytes before the sanitizer walks it.
// Twelve U+202E runes are 36 raw bytes against a 32-byte budget, so ten of them are
// kept and each becomes one space; a sanitize-first join would collapse all twelve to
// twelve bytes and fit whole.
func TestCapJoin_caps_before_it_sanitizes(t *testing.T) {
	t.Parallel()
	got := logtext.CapJoin([]string{strings.Repeat("\u202e", 12)}, 32)
	if want := strings.Repeat(" ", 10) + logtext.Marker; got != want {
		t.Errorf("CapJoin(12 x U+202E, 32) = %q, want %q: the cap runs on the raw bytes first", got, want)
	}
}

// TestMarker_names_the_cut_in_both_paths pins the sharing this package exists for,
// from the shared leaf's own side. Two consumers bound text with this marker and must
// not drift on the wording or on where its bytes are charged: CapJoin caps a path
// inventory under textsafe's Budget, and internal/convert hands the same const to
// textsafe.SanitizeSingleLineCapped for certificate-derived text. Both charge the
// marker against the limit.
func TestMarker_names_the_cut_in_both_paths(t *testing.T) {
	t.Parallel()
	const limit = 32
	long := strings.Repeat("a", 200)

	for _, tc := range []struct {
		name string
		got  string
	}{
		{"CapJoin", logtext.CapJoin([]string{long}, limit)},
		{"SanitizeSingleLineCapped", func() string { s, _ := textsafe.SanitizeSingleLineCapped(long, limit, logtext.Marker); return s }()},
	} {
		if !strings.HasSuffix(tc.got, logtext.Marker) {
			t.Errorf("%s(200 bytes, %d) = %q, want it to end in %q: one condition, one vocabulary", tc.name, limit, tc.got, logtext.Marker)
		}
		if len(tc.got) > limit {
			t.Errorf("%s(200 bytes, %d) is %d bytes, want at most the limit: the marker is charged against it", tc.name, limit, len(tc.got))
		}
	}
}

// TestPath_caps_an_attribute_at_4096_bytes pins the bound docs/monitoring.md states
// for every field carrying a path or an error: a value of exactly 4096 bytes is left
// whole, and a longer one keeps its sanitized head and ends in the marker within 4096
// bytes. The cap runs on the raw bytes first, so 6000 bytes of U+202E, which sanitize
// to fewer, are still cut.
func TestPath_caps_an_attribute_at_4096_bytes(t *testing.T) {
	t.Parallel()
	const limit, marker = 4096, "...(truncated)"
	if s := strings.Repeat("a", limit); logtext.Path(s) != s {
		t.Errorf("Path(%d bytes) was changed, want it whole: a value at the bound is not cut", limit)
	}
	deep := strings.Repeat("d/", 3000)
	if got, want := logtext.Path(deep), deep[:limit-len(marker)]+marker; got != want {
		t.Errorf("Path(6000-byte path) = %d bytes ending %q, want its first %d bytes and %q", len(got), got[max(0, len(got)-20):], limit-len(marker), marker)
	}
	// The cut of text the sanitizer resizes is textsafe's to define: Path must be
	// exactly its single-line cap at 4096 bytes with this app's marker.
	for name, in := range map[string]string{
		"hostile runes": strings.Repeat("\u202e", 2000),
		"invalid UTF-8": strings.Repeat("\xff", limit+1),
	} {
		want, cut := textsafe.SanitizeSingleLineCapped(in, limit, marker)
		if got := logtext.Path(in); !cut || got != want {
			t.Errorf("Path(%s, %d bytes) = %d bytes, want textsafe's %d-byte cap at %d with %q", name, len(in), len(got), len(want), limit, marker)
		}
	}
}

// TestPositions_caps_the_list_at_4096_bytes pins that a rejection list as long as an
// operator's setting is bounded like any attribute: the head stays exact and the cut
// ends in the marker.
func TestPositions_caps_the_list_at_4096_bytes(t *testing.T) {
	t.Parallel()
	positions := make([]int, 2000)
	for i := range positions {
		positions[i] = i + 1
	}
	full := make([]string, len(positions))
	for i, p := range positions {
		full[i] = strconv.Itoa(p)
	}
	const marker = "...(truncated)"
	if got, want := logtext.Positions(positions), strings.Join(full, ", ")[:4096-len(marker)]+marker; got != want {
		t.Errorf("Positions(1..2000) = %d bytes ending %q, want the first %d bytes of the list and %q", len(got), got[max(0, len(got)-20):], 4096-len(marker), marker)
	}
	if got := logtext.Positions([]int{2, 5}); got != "2, 5" {
		t.Errorf("Positions(2, 5) = %q, want \"2, 5\"", got)
	}
}
