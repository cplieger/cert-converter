package process

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/cplieger/cert-converter/internal/logtext"
	"github.com/cplieger/go/textsafe/v2"
	"pgregory.net/rapid"
)

// TestSampleOrphanPaths_properties pins the BYTE budget of the orphan report's paths
// attribute across the whole input space, which the table test cannot: it pins two fixed
// shapes (a realistic sample under the budget and one oversized single path), so a byte
// cut applied per path instead of to the joined sample satisfies both while letting a
// sample of fifteen 400-byte paths through whole. reconcile emits that record on every
// scan for as long as an orphan exists, so the bound is what keeps a permanent
// multi-kilobyte line out of the log.
//
// The properties are stated over the joins rather than by re-deriving the cut, so they
// cannot be satisfied by re-implementing the function under test: the sample is a
// byte-prefix of the join's sanitized form (no name is ever rewritten beyond the
// sanitizing gate), it never exceeds the budget with the marker inside, an unmarked
// sample is the whole sanitized join, and, for these valid UTF-8 names, a sample whose
// RAW join fits the budget is never cut and a cut one covers at least the budget's
// worth of RAW bytes less the marker and one rune. Invalid UTF-8, which the gate grows,
// is the fuzz target's. The raw cover is the
// cap-first order textsafe's Budget promises (/output is untrusted, so the sanitizer
// never walks more than the budget allows): a sample of collapsed multi-byte controls
// may print fewer bytes than the budget, but it never consumed fewer input bytes.
func TestSampleOrphanPaths_properties(t *testing.T) {
	t.Parallel()
	rapid.Check(t, func(rt *rapid.T) {
		lengths := rapid.SliceOfN(rapid.SampledFrom([]int{1, 12, 137, 205, 240, 400, 900}), 1, 30).
			Draw(rt, "path_lengths")
		// Multi-byte fill runes, so the cut offset lands inside a rune: the partial-rune
		// tail textsafe.CapBytes exists to prevent is invisible to a byte-count bound.
		// The last two are the hostile classes: each collapses to one ASCII space, so a
		// sample built from them prints fewer bytes than it consumed, which the raw-cover
		// property below accounts for.
		fill := []rune{'a', 'é', '→', '\n', '\u202e'}
		paths := make([]string, 0, len(lengths))
		for i, n := range lengths {
			paths = append(paths, strings.Repeat(string(fill[i%len(fill)]), n))
		}

		got := sampleOrphanPaths(paths)

		raw := strings.Join(paths, ",")
		full := textsafe.SanitizeSingleLine(raw)

		if !utf8.ValidString(got) {
			rt.Fatalf("sampleOrphanPaths(%d paths) rendered invalid UTF-8: a cut split a rune", len(paths))
		}
		kept := strings.TrimSuffix(got, logtext.Marker)
		if !strings.HasPrefix(full, kept) {
			rt.Fatalf("sampleOrphanPaths(%d paths) kept %d bytes that are not a prefix of the sanitized joined sample: a name was rewritten, or the sanitizing gate was skipped",
				len(paths), len(kept))
		}
		if len(got) > logtext.MaxAttrBytes {
			rt.Fatalf("sampleOrphanPaths(%d paths joining to %d raw bytes) rendered %d bytes, want at most %d: the marker is charged inside the budget",
				len(paths), len(raw), len(got), logtext.MaxAttrBytes)
		}
		if !strings.HasSuffix(got, logtext.Marker) {
			if got != full {
				rt.Fatalf("sampleOrphanPaths(%d paths joining to %d raw bytes) rendered %d unmarked bytes, want an unmarked sample to be the whole sanitized join: a reader cannot tell the list was cut",
					len(paths), len(raw), len(got))
			}
			return
		}
		if len(raw) <= logtext.MaxAttrBytes {
			rt.Fatalf("sampleOrphanPaths(%d paths joining to %d raw bytes) was cut, want the sample whole when the raw join fits the budget",
				len(paths), len(raw))
		}
		if minCovered, covered := logtext.MaxAttrBytes-len(logtext.Marker)-(utf8.UTFMax-1), rawCovered(raw, len(kept)); covered < minCovered {
			rt.Fatalf("sampleOrphanPaths(%d paths joining to %d raw bytes) kept %d bytes covering %d raw bytes, want at least %d: the rune backoff must not discard more than one rune",
				len(paths), len(raw), len(kept), covered, minCovered)
		}
	})
}

// rawCovered returns how many bytes of raw produce the first sanitizedLen bytes of
// textsafe.SanitizeSingleLine(raw). The sanitizer maps one rune to one rune, so the walk is exact.
func rawCovered(raw string, sanitizedLen int) int {
	out := 0
	for i, r := range raw {
		if out >= sanitizedLen {
			return i
		}
		out += len(textsafe.SanitizeSingleLine(string(r)))
	}
	return len(raw)
}
