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
	// Locations limits collection to these Cloud Run regions. When empty, the
	// plugin lists every Cloud Run location of each project.
	Locations []string
	// PolicyLabels are extra labels added to every piece of evidence.
	PolicyLabels map[string]string
}

// ParseConfig reads the plugin configuration passed by the agent.
//
// Projects come from project_ids (comma separated), then project_id, then the
// GOOGLE_CLOUD_PROJECT environment variable. At least one project is required.
// locations (comma separated) is optional.
func ParseConfig(raw map[string]string) (*PluginConfig, error) {
	config := &PluginConfig{
		ProjectIDs: ResolveProjectIDs(raw),
		Locations:  splitAndDedupe(raw["locations"]),
	}
	if len(config.ProjectIDs) == 0 {
		return nil, errors.New("no GCP project configured: set project_ids, project_id or GOOGLE_CLOUD_PROJECT")
	}

	if v := strings.TrimSpace(raw["policy_labels"]); v != "" {
		if err := json.Unmarshal([]byte(v), &config.PolicyLabels); err != nil {
			return nil, fmt.Errorf("could not parse policy_labels: %w", err)
		}
	}

	return config, nil
}

func ResolveProjectIDs(raw map[string]string) []string {
	if ids := splitAndDedupe(raw["project_ids"]); len(ids) > 0 {
		return ids
	}
	if ids := splitAndDedupe(raw["project_id"]); len(ids) > 0 {
		return ids[:1]
	}
	return splitAndDedupe(os.Getenv("GOOGLE_CLOUD_PROJECT"))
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
