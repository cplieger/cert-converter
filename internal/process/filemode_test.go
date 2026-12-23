package process

import (
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/cplieger/cert-converter/internal/outputpolicy"
	"github.com/cplieger/go/filesafe"
	"github.com/cplieger/go/slogx/capture"
)

// TestExpectedReach pins who besides the owner each file mode is meant to
// reach: the owning group, by list or by mode bits, under 0640, and nobody
// under 0600.
func TestExpectedReach(t *testing.T) {
	t.Parallel()
	if got := expectedReach(outputpolicy.FileModeOwner.Perm()); got != 0 {
		t.Errorf("expectedReach(0600) = %v, want none", got)
	}
	if got, want := expectedReach(outputpolicy.FileModeGroup.Perm()), filesafe.PrincipalOwningGroup|filesafe.PrincipalGroupBits; got != want {
		t.Errorf("expectedReach(0640) = %v, want %v", got, want)
	}
}

// TestFileReaches_reports_only_the_reach_beyond_the_file_mode pins the file
// guard under each mode: a reading made only of the classes the mode lets in
// holds no condition, any other class is reported with the grant of the classes
// beyond the expected ones while the reach stays the whole reading (the file's
// DEBUG reading carries the same grant), and an unproven reading is reported
// whole under either mode.
func TestFileReaches_reports_only_the_reach_beyond_the_file_mode(t *testing.T) {
	t.Parallel()
	file := func(p filesafe.PrincipalClass) *filesafe.Reach {
		return &filesafe.Reach{Kind: filesafe.ReachFile, Principals: p}
	}
	unproven := func(p filesafe.PrincipalClass) *filesafe.Reach {
		return &filesafe.Reach{Kind: filesafe.ReachUnproven, Principals: p}
	}
	for _, tc := range []struct {
		name      string
		mode      outputpolicy.FileMode
		reading   *filesafe.Reach
		wantGrant string // "" for no instance
	}{
		{"0640 owning group by list", outputpolicy.FileModeGroup, file(filesafe.PrincipalOwningGroup), ""},
		{"0640 group bits", outputpolicy.FileModeGroup, file(filesafe.PrincipalGroupBits), ""},
		{"0640 owning group and everyone", outputpolicy.FileModeGroup, file(filesafe.PrincipalOwningGroup | filesafe.PrincipalEveryone), grantACLEveryone},
		{"0640 group and other bits", outputpolicy.FileModeGroup, file(filesafe.PrincipalGroupBits | filesafe.PrincipalOtherBits), grantOther},
		{"0640 a named group", outputpolicy.FileModeGroup, file(filesafe.PrincipalNamedGroup), grantACLGroup},
		{"0640 owning group and a named user", outputpolicy.FileModeGroup, file(filesafe.PrincipalOwningGroup | filesafe.PrincipalNamedUser), grantACLUser},
		{"0640 unproven with group bits", outputpolicy.FileModeGroup, unproven(filesafe.PrincipalGroupBits), grantUnproven},
		{"0640 unproven", outputpolicy.FileModeGroup, unproven(0), grantUnproven},
		{"0640 a file reading with no class", outputpolicy.FileModeGroup, file(0), grantUnproven},
		{"0640 group bits beside a decoded list's owning group", outputpolicy.FileModeGroup, file(filesafe.PrincipalOwningGroup | filesafe.PrincipalGroupBits), grantUnproven},
		{"0600 owning group by list", outputpolicy.FileModeOwner, file(filesafe.PrincipalOwningGroup), grantACLGroup},
		{"0600 group bits", outputpolicy.FileModeOwner, file(filesafe.PrincipalGroupBits), grantGroup},
		{"0600 unproven", outputpolicy.FileModeOwner, unproven(0), grantUnproven},
		{"zero mode is owner-only", "", file(filesafe.PrincipalGroupBits), grantGroup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := &fileReaches{expect: expectedReach(tc.mode.Perm())}
			log, rec := capture.New()
			r.set(log, "site.pfx", tc.reading)
			inst := r.instance()
			if tc.wantGrant == "" {
				if inst != nil {
					t.Fatalf("instance() for %v = %+v, want none", tc.reading, inst)
				}
				if rec.Len() != 0 {
					t.Errorf("set(%v) logged %v, want no reading record for an expected reach", tc.reading, rec.Messages())
				}
				if !r.has("site.pfx") || r.files["site.pfx"] != nil {
					t.Errorf("the reading of site.pfx = %v (held %v), want a held owner-only-equivalent reading", r.files["site.pfx"], r.has("site.pfx"))
				}
				return
			}
			if inst == nil || inst.Grant != tc.wantGrant || inst.Reach != *tc.reading || inst.First != "site.pfx" || inst.Files != 1 {
				t.Fatalf("instance() for %v = %+v, want grant %s on site.pfx with the whole reading, 1 file", tc.reading, inst, tc.wantGrant)
			}
			if !rec.HasAttr(fileReachMsg, "grant", tc.wantGrant) || !rec.HasAttr(fileReachMsg, "reach", tc.reading.String()) {
				t.Errorf("set(%v) logged %v, want one DEBUG reading with grant %s and the whole reach", tc.reading, rec.Records(), tc.wantGrant)
			}

			// The probe's prediction follows the same rule.
			p := &fileReaches{expect: expectedReach(tc.mode.Perm()), probe: tc.reading}
			if inst := p.instance(); inst == nil || inst.Grant != tc.wantGrant || inst.Reach != *tc.reading || inst.First != "" {
				t.Errorf("instance() for the probe reading %v = %+v, want grant %s with no file", tc.reading, inst, tc.wantGrant)
			}
		})
	}
}

// TestFileReaches_ranks_files_by_the_reach_beyond_the_mode pins the ranking under
// 0640: a file whose excess is a named user ranks below one whose excess is a
// named group, even when its whole reading, with the owning group, ranks as a
// group too, and the instance carries the winner's whole reading.
func TestFileReaches_ranks_files_by_the_reach_beyond_the_mode(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.DiscardHandler)
	r := &fileReaches{expect: expectedReach(outputpolicy.FileModeGroup.Perm())}
	a := &filesafe.Reach{Kind: filesafe.ReachFile, Principals: filesafe.PrincipalOwningGroup | filesafe.PrincipalNamedUser}
	b := &filesafe.Reach{Kind: filesafe.ReachFile, Principals: filesafe.PrincipalNamedGroup}
	r.set(log, "a.pfx", a)
	r.set(log, "b.pfx", b)
	if inst := r.instance(); inst == nil || inst.First != "b.pfx" || inst.Grant != grantACLGroup || inst.Files != 2 || inst.Reach != *b {
		t.Errorf("instance() = %+v, want b.pfx first with grant %s, 2 files and b's whole reading", inst, grantACLGroup)
	}
}

// TestFileReaches_an_expected_reading_replaces_a_wide_one pins that a reading
// within the mode replaces an earlier wide one for the same file, so the
// condition clears, and that an expected probe prediction holds none.
func TestFileReaches_an_expected_reading_replaces_a_wide_one(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.DiscardHandler)
	r := &fileReaches{expect: expectedReach(outputpolicy.FileModeGroup.Perm()), probe: groupReach}
	if inst := r.instance(); inst != nil {
		t.Fatalf("a group-bits probe under 0640 holds %+v, want none", inst)
	}
	r.set(log, "site.pfx", otherReach)
	if inst := r.instance(); inst == nil || inst.Grant != grantOther {
		t.Fatalf("after an other-bits reading instance() = %+v, want grant other", inst)
	}
	r.set(log, "site.pfx", groupReach)
	if inst := r.instance(); inst != nil {
		t.Errorf("after a group-bits reading replaced it instance() = %+v, want none", inst)
	}
}

// TestScannerRun_writes_every_file_at_the_configured_mode pins Options.FileMode's
// wiring into the scan's writes: under 0640 every file a scan writes in /output,
// the PFX, the PEM pair and the flat ownership record, lands at 0640, and a written reading of
// the owning group holds no condition; under the zero value the same files land
// at 0600 and the same reading is reported.
// Serial: it swaps slog.Default() and the write seam.
func TestScannerRun_writes_every_file_at_the_configured_mode(t *testing.T) {
	for _, tc := range []struct {
		mode      outputpolicy.FileMode
		wantPerm  os.FileMode
		wantGrant string
	}{
		{outputpolicy.FileModeGroup, 0o640, ""},
		{"", 0o600, grantACLGroup},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			written := &filesafe.Reach{Kind: filesafe.ReachFile, Principals: filesafe.PrincipalOwningGroup}
			durable := true
			stubWriteReach(t, &written, &durable)
			in, out := t.TempDir(), t.TempDir()
			writeSelfSignedPair(t, in, "live")
			logs := captureLogs(t)
			scanner := newVerdictScanner(in, out, Options{FileMode: tc.mode, Formats: outputpolicy.Formats{PFX: true, PEM: true}})

			res := runScans(t, scanner, 1)
			perms := map[string]os.FileMode{}
			err := filepath.WalkDir(out, func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				info, err := d.Info()
				if err != nil {
					return err
				}
				rel, err := filepath.Rel(out, path)
				perms[filepath.ToSlash(rel)] = info.Mode().Perm()
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"live.pfx", "live.crt", "live.key", claimsFile} {
				if perm, ok := perms[name]; !ok || perm != tc.wantPerm {
					t.Errorf("FileMode %q: %s written %v at %v, want %v (files %v)", tc.mode, name, ok, perm, tc.wantPerm, perms)
				}
			}
			switch {
			case tc.wantGrant == "" && res.FileReach != nil:
				t.Errorf("FileMode %q with an owning-group reading: FileReach = %+v, want none", tc.mode, res.FileReach)
			case tc.wantGrant != "" && (res.FileReach == nil || res.FileReach.Grant != tc.wantGrant):
				t.Errorf("FileMode %q with an owning-group reading: FileReach = %+v, want grant %s", tc.mode, res.FileReach, tc.wantGrant)
			}
			if got, want := logs.CountLevel(slog.LevelWarn, fileReachMsg), map[bool]int{true: 0, false: 1}[tc.wantGrant == ""]; got != want {
				t.Errorf("FileMode %q logged %d reach WARNs, want %d; log = %q", tc.mode, got, want, logs.Messages())
			}
		})
	}
}
