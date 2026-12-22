package internal

import (
	"slices"
	"testing"
)

// The project to scan is resolved in this order:
//  1. project_ids (comma separated list)
//  2. project_id (single project)
//  3. the GOOGLE_CLOUD_PROJECT environment variable
// The ResolveProjectIDs tests below cover each step of that order.

// TestResolveProjectIDsPrefersProjectIDsList checks that project_ids wins over
// both project_id and the environment, and that the list is cleaned up:
// whitespace is trimmed, empty entries are dropped and duplicates are removed
// while keeping the original order.
func TestResolveProjectIDsPrefersProjectIDsList(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_PROJECT", "env-project")

	got := ResolveProjectIDs(map[string]string{
		// Padded, duplicated and with empty entries on purpose.
		"project_ids": " project-a, project-b ,project-a,, ",
		"project_id":  "single-project",
	})
	want := []string{"project-a", "project-b"}
	if !slices.Equal(got, want) {
		t.Fatalf("ResolveProjectIDs() = %v, want %v", got, want)
	}
}

// TestResolveProjectIDsFallsBackToProjectID checks that a project_ids value
// containing only whitespace is treated as unset, so project_id is used
// (trimmed) and the environment variable is still ignored.
func TestResolveProjectIDsFallsBackToProjectID(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_PROJECT", "env-project")

	got := ResolveProjectIDs(map[string]string{"project_ids": "  ", "project_id": " single-project "})
	if !slices.Equal(got, []string{"single-project"}) {
		t.Fatalf("ResolveProjectIDs() = %v, want [single-project]", got)
	}
}

// TestResolveProjectIDsFallsBackToEnvironment checks that with neither config
// key set, the project comes from GOOGLE_CLOUD_PROJECT.
func TestResolveProjectIDsFallsBackToEnvironment(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_PROJECT", "env-project")

	got := ResolveProjectIDs(map[string]string{})
	if !slices.Equal(got, []string{"env-project"}) {
		t.Fatalf("ResolveProjectIDs() = %v, want [env-project]", got)
	}
}

// TestParseConfigRequiresAProject checks that ParseConfig errors when no
// project can be resolved from any of the three sources.
func TestParseConfigRequiresAProject(t *testing.T) {
	// Blank the env fallback so the developer's own setting can't leak in.
	t.Setenv("GOOGLE_CLOUD_PROJECT", "")

	if _, err := ParseConfig(map[string]string{}); err == nil {
		t.Fatal("ParseConfig() error = nil, want an error when no project is configured")
	}
}

// TestParseConfigReadsPolicyLabels checks that policy_labels, given as a JSON
// object string, is decoded into the map of extra labels added to evidence.
func TestParseConfigReadsPolicyLabels(t *testing.T) {
	config, err := ParseConfig(map[string]string{
		"project_id":    "project-a",
		"policy_labels": `{"team":"platform"}`,
	})
	if err != nil {
		t.Fatalf("ParseConfig() error = %v", err)
	}
	if config.PolicyLabels["team"] != "platform" {
		t.Fatalf("ParseConfig() policy labels = %v, want team=platform", config.PolicyLabels)
	}
}

// TestParseConfigRejectsInvalidPolicyLabels checks that policy_labels which
// isn't valid JSON is reported as a config error rather than ignored.
func TestParseConfigRejectsInvalidPolicyLabels(t *testing.T) {
	_, err := ParseConfig(map[string]string{
		"project_id":    "project-a",
		"policy_labels": `not-json`,
	})
	if err == nil {
		t.Fatal("ParseConfig() error = nil, want an error for invalid policy_labels")
	}
}

// TestParseConfigReadsLocations checks that locations is optional and, when
// set, is trimmed and deduplicated like project_ids, so collection can be
// limited to known regions instead of listing every Cloud Run location.
func TestParseConfigReadsLocations(t *testing.T) {
	config, err := ParseConfig(map[string]string{"project_id": "project-a"})
	if err != nil {
		t.Fatalf("ParseConfig() error = %v", err)
	}
	if len(config.Locations) != 0 {
		t.Fatalf("Locations = %v, want none when unset", config.Locations)
	}

	config, err = ParseConfig(map[string]string{"project_id": "project-a", "locations": " europe-west2,us-central1,europe-west2 "})
	if err != nil {
		t.Fatalf("ParseConfig() error = %v", err)
	}
	if !slices.Equal(config.Locations, []string{"europe-west2", "us-central1"}) {
		t.Fatalf("Locations = %v, want [europe-west2 us-central1]", config.Locations)
	}
}
