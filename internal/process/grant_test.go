package process

import (
	"slices"
	"testing"

	"github.com/cplieger/go/filesafe"
	"github.com/cplieger/go/health/v2"
)

// TestGrantOf pins the grant fact for every class filesafe reports, alone and
// in the mixes that decide: the widest grant wins, and a reach filesafe could
// not show, an empty set, an unknown class or mode bits beside list entries
// read unproven. Every grant is one data_reach_wide declares.
func TestGrantOf(t *testing.T) {
	dir := func(p filesafe.PrincipalClass) *filesafe.Reach {
		return &filesafe.Reach{Kind: filesafe.ReachDir, Principals: p}
	}
	for _, tc := range []struct {
		reach *filesafe.Reach
		want  string
	}{
		{nil, ""},
		{dir(filesafe.PrincipalGroupBits), "group"},
		{dir(filesafe.PrincipalOtherBits), "other"},
		{dir(filesafe.PrincipalGroupBits | filesafe.PrincipalOtherBits), "other"},
		{dir(filesafe.PrincipalNamedUser), "acl_user"},
		{dir(filesafe.PrincipalNamedGroup), "acl_group"},
		{dir(filesafe.PrincipalOwningGroup), "acl_group"},
		{dir(filesafe.PrincipalNamedUser | filesafe.PrincipalOwningGroup), "acl_group"},
		{dir(filesafe.PrincipalEveryone | filesafe.PrincipalNamedGroup), "acl_everyone"},
		{dir(filesafe.PrincipalGroupBits | filesafe.PrincipalOwningGroup), "unproven"},
		{dir(0), "unproven"},
		{dir(0x80), "unproven"},
		{&filesafe.Reach{Kind: filesafe.ReachUnproven, Principals: filesafe.PrincipalGroupBits}, "unproven"},
	} {
		got := grantOf(tc.reach)
		if got != tc.want {
			t.Errorf("grantOf(%v) = %q, want %q", tc.reach, got, tc.want)
		}
		if spec := health.DataReachWide().Facts[1]; got != "" && !slices.Contains(spec.Values, got) {
			t.Errorf("grantOf(%v) = %q, which %s's %s values %v do not hold", tc.reach, got, condDataReachWide, spec.Name, spec.Values)
		}
	}
}
