package internal

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

type PluginConfig struct {
	// ProjectIDs are the GCP projects whose Cloud Run services are collected.
	ProjectIDs []string
	// Locations limits collection to these locations. Empty means every
	// location Cloud Run offers each project.
	Locations []string
	// PolicyLabels are extra labels added to every piece of evidence.
	PolicyLabels map[string]string
}

// ParseConfig reads the plugin configuration passed by the agent.
//
// Projects come from project_ids (comma separated), then project_id, then the
// GOOGLE_CLOUD_PROJECT environment variable. At least one project is required,
// and project_id must name only one.
func ParseConfig(raw map[string]string) (*PluginConfig, error) {
	projectIDs, err := resolveProjectIDs(raw)
	if err != nil {
		return nil, err
	}
	if len(projectIDs) == 0 {
		return nil, errors.New("no GCP project configured: set project_ids, project_id or GOOGLE_CLOUD_PROJECT")
	}
	config := &PluginConfig{
		ProjectIDs: projectIDs,
		Locations:  splitAndDedupe(raw["locations"]),
	}

	if v := strings.TrimSpace(raw["policy_labels"]); v != "" {
		if err := json.Unmarshal([]byte(v), &config.PolicyLabels); err != nil {
			return nil, fmt.Errorf("could not parse policy_labels: %w", err)
		}
	}

	return config, nil
}

// resolveProjectIDs returns the projects to collect from, or none if no source
// sets one. It returns an error if project_id is used and lists several.
func resolveProjectIDs(raw map[string]string) ([]string, error) {
	if ids := splitAndDedupe(raw["project_ids"]); len(ids) > 0 {
		return ids, nil
	}
	if ids := splitAndDedupe(raw["project_id"]); len(ids) > 0 {
		if len(ids) > 1 {
			return nil, fmt.Errorf("project_id must be a single project, got %q: use project_ids for several projects", raw["project_id"])
		}
		return ids, nil
	}
	return splitAndDedupe(os.Getenv("GOOGLE_CLOUD_PROJECT")), nil
}

func splitAndDedupe(value string) []string {
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	seen := make(map[string]bool, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" || seen[part] {
			continue
		}
		seen[part] = true
		result = append(result, part)
	}
	return result
}
