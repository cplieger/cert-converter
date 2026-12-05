package layout_test

import (
	"testing"

	"github.com/cplieger/cert-converter/internal/layout"
)

func TestSecretFiles_holds_only_the_cleaned_members(t *testing.T) {
	t.Parallel()
	set := layout.NewSecretFiles([]string{"credentials/pfx-pass", "./pfx"})
	for _, tc := range []struct {
		rel  string
		want bool
	}{
		{"credentials/pfx-pass", true},
		{"credentials//pfx-pass", true},
		{"pfx", true},
		{"credentials/pfx-pass.bak", false},
		{"other/credentials/pfx-pass", false},
		{"credentials", false},
		{"site.pfx", false},
	} {
		if got := set.Holds(tc.rel); got != tc.want {
			t.Errorf("Holds(%q) = %v, want %v", tc.rel, got, tc.want)
		}
	}
	if (layout.SecretFiles{}).Holds("pfx") {
		t.Error("the zero set holds a path")
	}
}
