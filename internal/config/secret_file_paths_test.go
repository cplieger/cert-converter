package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cplieger/go/slogx/capture"
)

// TestLoad_reports_the_paths_of_the_files_that_supplied_a_password pins
// Config.SecretFilePaths: only a file that answered is listed, so an env value
// beside an unset _FILE adds nothing.
func TestLoad_reports_the_paths_of_the_files_that_supplied_a_password(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	output := write("pfx-pass", "output-secret\n")
	input := write("input-pass", "input-secret\n")

	for _, tc := range []struct {
		name string
		env  map[string]string
		want []string
	}{
		{"both files", map[string]string{"PFX_PASSWORD_FILE": output, "INPUT_PFX_PASSWORD_FILE": input}, []string{output, input}},
		{"output file only", map[string]string{"PFX_PASSWORD_FILE": output, "INPUT_PFX_PASSWORD": "input-secret"}, []string{output}},
		{"input file only", map[string]string{"PFX_PASSWORD": "output-secret", "INPUT_PFX_PASSWORD_FILE": input}, []string{input}},
		{"environment only", map[string]string{"PFX_PASSWORD": "output-secret", "INPUT_PFX_PASSWORD": "input-secret"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			capture.Default(t)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() = %v, want nil", err)
			}
			if !slices.Equal(cfg.SecretFilePaths, tc.want) {
				t.Errorf("SecretFilePaths = %q, want %q", cfg.SecretFilePaths, tc.want)
			}
		})
	}
}
