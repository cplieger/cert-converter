package process

import (
	"context"
	"log/slog"
	"maps"
	"os"
	"slices"

	"github.com/cplieger/cert-converter/internal/logtext"
	"github.com/cplieger/go/filesafe"
)

// FileReach is the data_reach_wide instance over the files cert-converter writes
// in /output at a mode of its own choosing: who besides their owner, and the
// owning group under OUTPUT_FILE_MODE=0640, can reach them, as the widest
// current reading.
type FileReach struct {
	// Grant is health's grant fact for the part of Reach beyond the expected
	// classes (grantOf of fileReaches.beyond).
	Grant string
	// First is the file Reach was read on, relative to /output: the first in path
	// order among the widest readings, or "" for the start probe's prediction.
	First string
	// Reach is that file's reading.
	Reach filesafe.Reach
	// Files is how many files read wider than their mode allows; the start
	// probe's prediction counts as none.
	Files int
}

// fileReachMsg is the one standing record of the data_reach_wide instance.
const fileReachMsg = "a file cert-converter wrote in /output is not shown owner-only"

// fileReachRemediation is the operator action for fileReachMsg.
const fileReachRemediation = "for a group or other grant, set the file back to the mode OUTPUT_FILE_MODE names (0600 unless it is 0640); for an access-list grant, " +
	"remove the entry that widens files in /output; on a share that does not enforce file modes (SMB, an NFS " +
	"client mount) the reach stays unproven, which is expected there"

// The instance's id and path kind, as the condition family serves them.
const (
	FileReachID   = "output:data"
	FileReachKind = "data"
)

// fileReaches is the reach reading of each file cert-converter wrote or found
// in /output, by path relative to /output, for the files that read wider than
// their mode allows: a write replaces a file's reading, a file found again
// replaces it, and a file shown gone drops it. A file the scan did not reach
// keeps its last reading.
type fileReaches struct {
	// probe is the start probe's prediction for a file written at the /output
	// root, held until a scan runs to the end and its readings replace it.
	probe *filesafe.Reach
	// files holds every file's last reading, nil for one that shows no class
	// beyond expect.
	files map[string]*filesafe.Reach
	// expect is the classes the files' mode lets reach them (expectedReach),
	// which the guard does not report.
	expect filesafe.PrincipalClass
}

// expectedReach is who besides the owner a file written at mode is meant to
// reach: its owning group, by access-control entry or by mode bits, when mode
// lets the group read it, and nobody otherwise.
func expectedReach(mode os.FileMode) filesafe.PrincipalClass {
	if mode&0o040 != 0 {
		return filesafe.PrincipalOwningGroup | filesafe.PrincipalGroupBits
	}
	return 0
}

// beyond is the part of reach the guard reports: its classes less the expected
// ones, nil when none is left. A reading grantOf calls unproven is returned
// whole, since nothing shows that only the expected classes reach the file.
func (r *fileReaches) beyond(reach *filesafe.Reach) *filesafe.Reach {
	if reach == nil || grantOf(reach) == grantUnproven {
		return reach
	}
	b := *reach
	b.Principals &^= r.expect
	if b.Principals == 0 {
		return nil
	}
	return &b
}

// set records rel's reading, nil for one with no class beyond the expected
// ones, and logs a wide one to log. A nil fileReaches records nothing.
func (r *fileReaches) set(log *slog.Logger, rel string, reach *filesafe.Reach) {
	if r == nil {
		return
	}
	if r.files == nil {
		r.files = make(map[string]*filesafe.Reach)
	}
	wide := r.beyond(reach)
	if wide == nil {
		r.files[rel] = nil
		return
	}
	r.files[rel] = reach
	log.Debug(fileReachMsg, "path", logtext.Path(rel), "grant", grantOf(wide), "reach", reach.String())
}

// drop forgets rel's reading: no file of cert-converter's is at rel any more.
func (r *fileReaches) drop(rel string) {
	if r != nil {
		delete(r.files, rel)
	}
}

// has reports whether rel holds a reading.
func (r *fileReaches) has(rel string) bool {
	if r == nil {
		return false
	}
	_, ok := r.files[rel]
	return ok
}

// keepOnly forgets every reading whose path keep refuses.
func (r *fileReaches) keepOnly(keep func(rel string) bool) {
	if r == nil {
		return
	}
	maps.DeleteFunc(r.files, func(rel string, _ *filesafe.Reach) bool { return !keep(rel) })
}

// instance is the data_reach_wide instance the readings hold: the widest of the
// file readings and, until a scan runs to the end, the start probe's
// prediction, so a scan that stops part way never shows a narrower grant than
// the prediction; nil when none shows a class beyond the expected ones. A
// grant is that of the classes beyond them; the reach is the whole reading.
func (r *fileReaches) instance() *FileReach {
	var widest *FileReach
	if wide := r.beyond(r.probe); wide != nil {
		widest = &FileReach{Grant: grantOf(wide), Reach: *r.probe}
	}
	files := 0
	for _, rel := range slices.Sorted(maps.Keys(r.files)) {
		reach := r.files[rel]
		if reach == nil {
			continue
		}
		files++
		if grant := grantOf(r.beyond(reach)); widest == nil || grantRank(grant) > grantRank(widest.Grant) {
			widest = &FileReach{Grant: grant, First: rel, Reach: *reach}
		}
	}
	if widest != nil {
		widest.Files = files
	}
	return widest
}

// reportFileReach reports the readings' instance as the standing data_reach_wide
// condition and returns it: a WARN when it begins or its grant changes, DEBUG
// while it holds, and the clear record once no reading shows a class beyond
// the expected ones, to log. A scan that ran to the end has replaced the start
// probe's prediction.
func (s *Scanner) reportFileReach(log *slog.Logger, complete bool) *FileReach {
	if complete {
		s.fileReach.probe = nil
	}
	key := standingKey{kind: condDataReachWide}
	inst := s.fileReach.instance()
	if inst == nil {
		s.standing.clear(log, key)
		return nil
	}
	level := slog.LevelDebug
	if s.standing.reportState(key, 1, inst.Grant) {
		level = slog.LevelWarn
	}
	attrs := []any{
		attrCondition, condDataReachWide, "id", FileReachID, "path_kind", FileReachKind,
		"grant", inst.Grant, "reach", inst.Reach.String(), "files", inst.Files,
	}
	if inst.First != "" {
		attrs = append(attrs, "first", logtext.Path(inst.First))
	}
	log.Log(context.Background(), level, fileReachMsg, append(attrs, "remediation", fileReachRemediation)...)
	return inst
}

// FileReach is the instance the start probe's reading holds, for the condition
// family to serve before the first scan. Call it before the first Run.
func (s *Scanner) FileReach() *FileReach {
	return s.fileReach.instance()
}

// The grant values of health's data_reach_wide code, in the order its
// documentation (health/docs/conditions.md) gives.
const (
	grantGroup, grantOther                        = "group", "other"
	grantACLUser, grantACLGroup, grantACLEveryone = "acl_user", "acl_group", "acl_everyone"
	grantUnproven                                 = "unproven"
)

// grantOf is data_reach_wide's grant fact for reach: the widest grant beyond the
// owner, group or other by mode bits and acl_user, acl_group or acl_everyone by
// access-control entry, and unproven when filesafe could not show the reach or
// reports classes no grant names. filesafe sets the mode-bit classes only where
// it decoded no list, so classes of both kinds read unproven too. A nil reach,
// which holds no condition, has "".
func grantOf(reach *filesafe.Reach) string {
	if reach == nil {
		return ""
	}
	const (
		mode = filesafe.PrincipalGroupBits | filesafe.PrincipalOtherBits
		list = filesafe.PrincipalNamedUser | filesafe.PrincipalNamedGroup | filesafe.PrincipalOwningGroup | filesafe.PrincipalEveryone
	)
	p := reach.Principals
	switch {
	case reach.Kind == filesafe.ReachUnproven, p == 0, p&^(mode|list) != 0, p&mode != 0 && p&list != 0:
		return grantUnproven
	case p&filesafe.PrincipalOtherBits != 0:
		return grantOther
	case p&filesafe.PrincipalGroupBits != 0:
		return grantGroup
	case p&filesafe.PrincipalEveryone != 0:
		return grantACLEveryone
	case p&(filesafe.PrincipalNamedGroup|filesafe.PrincipalOwningGroup) != 0:
		return grantACLGroup
	}
	return grantACLUser
}

// grantRank orders the grants by how many principals they admit: a named user,
// then a group, then everyone, then a reach no reading could show.
func grantRank(grant string) int {
	switch grant {
	case grantACLUser:
		return 1
	case grantGroup, grantACLGroup:
		return 2
	case grantOther, grantACLEveryone:
		return 3
	default:
		// grantUnproven, the one grant left.
		return 4
	}
}
