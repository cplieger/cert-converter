// Package logtext holds this app's log-boundary text helpers: the app-wide
// truncation marker for text headed for a diagnostic, deliberately louder than
// textsafe's own "...", so an operator can tell a cut record from one that ends
// there; MaxAttrBytes, the bound on one attribute; the sanitizing and capping gate
// every filesystem-derived log attribute passes through (Path); the bounded
// path-inventory renderer (CapJoin); and Positions, which names a rejected entry or
// argument by where it sits instead of by its text.
//
// The rule its callers follow, stated once so a reader can check it: every log
// attribute whose text the app did not write itself (a path, an error's text, a
// certificate-derived detail) is emitted as Path(text), CapJoin(names, MaxAttrBytes)
// or Positions(positions) at the log site, without consulting where the value came
// from, so no such attribute exceeds MaxAttrBytes.
package logtext

import (
	"strconv"

	"github.com/cplieger/go/textsafe"
)

// Marker is the truncation suffix Path, CapJoin and internal/convert hand textsafe.
const Marker = "...(truncated)"

// MaxAttrBytes bounds one log attribute, Marker included: the /input walk opens one
// component at a time, so a name a co-writer chooses has no length limit, and the
// records naming it repeat on every scan.
const MaxAttrBytes = 4096

// Path makes one filesystem-derived string safe to emit as a log attribute: it is
// capped to MaxAttrBytes before it is sanitized, and a cut value ends in Marker.
func Path(s string) string {
	text, _ := textsafe.SanitizeSingleLineCapped(s, MaxAttrBytes, Marker)
	return text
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
// setting. The list is capped at MaxAttrBytes like any attribute, a cut one ending
// in Marker.
func Positions(positions []int) string {
	budget := textsafe.NewSingleLineBudget(MaxAttrBytes, Marker)
	for i, p := range positions {
		if i > 0 && !budget.Write(", ") {
			break
		}
		if !budget.Write(strconv.Itoa(p)) {
			break
		}
	}
	text, _ := budget.Result()
	return text
}
