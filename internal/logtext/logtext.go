// Package logtext holds this app's log-boundary text helpers: the app-wide
// truncation marker for text headed for a diagnostic, deliberately louder than
// textsafe's own "...", so an operator can tell a cut record from one that ends
// there; the sanitizing gate every filesystem-derived log attribute passes through
// (Path); the bounded path-inventory renderer (CapJoin); and Positions, which names a
// rejected entry or argument by where it sits instead of by its text.
//
// The rule its four consumers follow, stated once so a reader can check it: in main,
// internal/process, internal/watch and internal/mounts every `"error"` attribute is
// emitted as Path(err.Error()) at the log site, without consulting where the value came
// from: an error's text is filesystem-derived wherever the filesystem reached it.
package logtext

import (
	"strconv"
	"strings"

	"github.com/cplieger/go/textsafe"
)

// Marker is the truncation suffix CapJoin and internal/convert hand textsafe.
const Marker = "...(truncated)"

// Path makes one filesystem-derived string safe to emit as a log attribute.
func Path(s string) string {
	return textsafe.SanitizeSingleLine(s)
}

// CapJoin renders an inventory of filesystem-derived names as one comma-separated log
// attribute of at most limit bytes, Marker included, under textsafe's single-line
// Budget: each name and separator is capped on a rune boundary to what is left of the
// budget BEFORE it is sanitized, so a hostile tree bounds the sanitizer's work as well
// as the attribute, and the inventory is never materialised whole. The first write the
// budget refuses ends the walk, since every later one would be refused too. A cut
// inventory ends in Marker, unless limit is too small to hold it whole, when the cut
// text carries no marker.
func CapJoin(names []string, limit int) string {
	budget := textsafe.NewSingleLineBudget(limit, Marker)
	for i, name := range names {
		if i > 0 && !budget.Write(",") {
			break
		}
		if !budget.Write(name) {
			break
		}
	}
	text, _ := budget.Result()
	return text
}

// Positions renders one-based positions as "2, 5", the form a rejection names a
// list entry or argument by: its text may be a credential pasted into the wrong
// setting.
func Positions(positions []int) string {
	texts := make([]string, len(positions))
	for i, p := range positions {
		texts[i] = strconv.Itoa(p)
	}
	return strings.Join(texts, ", ")
}
