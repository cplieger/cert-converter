package config

import (
	"os"
	"testing"
)

// TestMain clears every password setting the host may export, so each test
// starts from no password channel and sets only the ones its fixture names. A
// t.Setenv on a variable that was unset here restores it to unset.
func TestMain(m *testing.M) {
	for _, key := range []string{
		"PFX_PASSWORD", "PFX_PASSWORD_FILE", "PFX_ALLOW_EMPTY_PASSWORD",
		"INPUT_PFX_PASSWORD", "INPUT_PFX_PASSWORD_FILE",
	} {
		if err := os.Unsetenv(key); err != nil {
			panic(err)
		}
	}
	os.Exit(m.Run())
}
