package outputpolicy

import (
	"os"
	"slices"
	"testing"
)

// TestParseFileMode pins OUTPUT_FILE_MODE's exact vocabulary: only "0600" and
// "0640" are known, empty means the default, and every other spelling, of the
// same numbers included, falls back to the owner-only mode with known false.
func TestParseFileMode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		raw       string
		want      FileMode
		wantKnown bool
	}{
		{"", FileModeOwner, true},
		{"0600", FileModeOwner, true},
		{"0640", FileModeGroup, true},
		{"640", FileModeOwner, false},
		{"600", FileModeOwner, false},
		{"0o640", FileModeOwner, false},
		{" 0640", FileModeOwner, false},
		{"0640 ", FileModeOwner, false},
		{"0640\n", FileModeOwner, false},
		{"00640", FileModeOwner, false},
		{"0644", FileModeOwner, false},
		{"0660", FileModeOwner, false},
		{"0604", FileModeOwner, false},
		{"0700", FileModeOwner, false},
		{"0640,0600", FileModeOwner, false},
		{"group", FileModeOwner, false},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			t.Parallel()
			got, known := ParseFileMode(tc.raw)
			if got != tc.want || known != tc.wantKnown {
				t.Errorf("ParseFileMode(%q) = (%q, %v), want (%q, %v)", tc.raw, got, known, tc.want, tc.wantKnown)
			}
		})
	}
}

// TestFileModePerm pins the bits each mode writes, and that a value outside the
// domain, the zero value included, writes owner-only.
func TestFileModePerm(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		mode FileMode
		want os.FileMode
	}{
		{FileModeOwner, 0o600},
		{FileModeGroup, 0o640},
		{"", 0o600},
		{"0644", 0o600},
		{"0660", 0o600},
	} {
		if got := tc.mode.Perm(); got != tc.want {
			t.Errorf("FileMode(%q).Perm() = %04o, want %04o", tc.mode, got, tc.want)
		}
	}
	if got := DefaultFileMode(); got != FileModeOwner {
		t.Errorf("DefaultFileMode() = %q, want %q", got, FileModeOwner)
	}
}

// TestFileModes_advertises_exactly_what_the_parser_accepts pins the "stated
// once" contract as TestLifecycleModes does: the advertised values are the two
// modes in order, each round-trips through ParseFileMode, and the slice is a
// copy.
func TestFileModes_advertises_exactly_what_the_parser_accepts(t *testing.T) {
	t.Parallel()
	got := FileModes()
	want := []FileMode{FileModeOwner, FileModeGroup}
	if !slices.Equal(got, want) {
		t.Fatalf("FileModes() = %q, want %q", got, want)
	}
	for _, m := range got {
		if parsed, known := ParseFileMode(string(m)); parsed != m || !known {
			t.Errorf("ParseFileMode(%q) = (%q, %v), want (%q, true)", m, parsed, known, m)
		}
	}
	got[0] = "0777"
	if again := FileModes(); again[0] != FileModeOwner {
		t.Errorf("FileModes() after editing a returned slice = %q, want a fresh copy", again)
	}
}
