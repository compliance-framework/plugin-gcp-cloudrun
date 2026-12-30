package internal

import (
	"slices"
	"strings"
	"testing"
)

// TestParseConfigResolvesProjects checks where projects come from, in order:
// project_ids, then project_id, then GOOGLE_CLOUD_PROJECT. Values are trimmed,
// blanks and duplicates dropped, and the order kept.
func TestParseConfigResolvesProjects(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_PROJECT", "env-project")

	for name, test := range map[string]struct {
		raw  map[string]string
		want []string
	}{
		"project_ids wins and is cleaned up": {
			raw:  map[string]string{"project_ids": " project-b, project-a ,project-b,, ", "project_id": "single"},
			want: []string{"project-b", "project-a"},
		},
		"project_id when project_ids is blank": {
			raw:  map[string]string{"project_ids": "  ", "project_id": " single "},
			want: []string{"single"},
		},
		"environment when neither key is set": {
			raw:  map[string]string{},
			want: []string{"env-project"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			config, err := ParseConfig(test.raw)
			if err != nil {
				t.Fatalf("ParseConfig() error = %v", err)
			}
			if !slices.Equal(config.ProjectIDs, test.want) {
				t.Errorf("ProjectIDs = %v, want %v", config.ProjectIDs, test.want)
			}
		})
	}
}

// TestParseConfigReadsOptionalKeys checks that locations is read as a list and
// policy_labels as a JSON object, and that both may be left out.
func TestParseConfigReadsOptionalKeys(t *testing.T) {
	config, err := ParseConfig(map[string]string{
		"project_ids":   "project-a",
		"locations":     "europe-west1, us-central1,europe-west1",
		"policy_labels": `{"team":"platform"}`,
	})
	if err != nil {
		t.Fatalf("ParseConfig() error = %v", err)
	}
	if want := []string{"europe-west1", "us-central1"}; !slices.Equal(config.Locations, want) {
		t.Errorf("Locations = %v, want %v", config.Locations, want)
	}
	if len(config.PolicyLabels) != 1 || config.PolicyLabels["team"] != "platform" {
		t.Errorf("PolicyLabels = %v, want team=platform", config.PolicyLabels)
	}

	config, err = ParseConfig(map[string]string{"project_ids": "project-a"})
	if err != nil {
		t.Fatalf("ParseConfig() without optional keys: error = %v", err)
	}
	if len(config.Locations) != 0 || len(config.PolicyLabels) != 0 {
		t.Errorf("ParseConfig() = %+v, want no locations or labels", config)
	}
}

// TestParseConfigRejectsBadConfig checks that config which can't be honoured
// is an error that names the key to fix, rather than being partly ignored.
func TestParseConfigRejectsBadConfig(t *testing.T) {
	// Blank the fallback so the developer's own setting can't leak in.
	t.Setenv("GOOGLE_CLOUD_PROJECT", "")

	for name, test := range map[string]struct {
		raw  map[string]string
		want string
	}{
		"no project anywhere":            {map[string]string{}, "project_ids"},
		"several projects in project_id": {map[string]string{"project_id": "project-a,project-b"}, "use project_ids"},
		"policy_labels is not JSON":      {map[string]string{"project_id": "project-a", "policy_labels": "team=platform"}, "policy_labels"},
		"policy_labels value not a string": {
			map[string]string{"project_id": "project-a", "policy_labels": `{"team":{"name":"platform"}}`}, "policy_labels",
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseConfig(test.raw)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("ParseConfig() error = %v, want one mentioning %q", err, test.want)
			}
		})
	}
}
