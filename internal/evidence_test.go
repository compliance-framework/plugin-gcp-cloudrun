package internal

import "testing"

// TestBuildServiceEvidenceContextLabels checks the labels attached to a
// service's evidence: the identity labels are always present, extra labels
// from policy_labels are added, and an extra label can't override an identity
// label (here resource_name), so evidence can't be attributed to the wrong
// service through config.
func TestBuildServiceEvidenceContextLabels(t *testing.T) {
	service := ServiceResource{
		Name:         "billing-api",
		ProjectID:    "project-a",
		Location:     "europe-west2",
		ResourceName: ServiceResourceName("project-a", "europe-west2", "billing-api"),
	}

	ctx := BuildServiceEvidenceContext(service, map[string]string{
		"team":          "platform",       // extra label: should be added
		"resource_name": "should-not-win", // clashes with an identity label: should be ignored
	})

	want := map[string]string{
		"provider":      "gcp",
		"type":          "cloudrun-service",
		"resource_name": "projects/project-a/locations/europe-west2/services/billing-api",
		"service_name":  "billing-api",
		"project_id":    "project-a",
		"location":      "europe-west2",
		"team":          "platform",
	}
	for key, value := range want {
		if ctx.Labels[key] != value {
			t.Errorf("label %s = %q, want %q", key, ctx.Labels[key], value)
		}
	}
	// No labels beyond the expected set.
	if len(ctx.Labels) != len(want) {
		t.Errorf("labels = %v, want exactly %v", ctx.Labels, want)
	}
}

// TestBuildServiceEvidenceContextInventory checks that each service produces
// one inventory item with a stable "gcp-cloudrun/<project>/<location>/<service>"
// identifier, and that the evidence has two subjects: the shared Cloud Run
// component and that inventory item.
func TestBuildServiceEvidenceContextInventory(t *testing.T) {
	ctx := BuildServiceEvidenceContext(ServiceResource{Name: "billing-api", ProjectID: "project-a", Location: "europe-west2"}, nil)

	if len(ctx.Inventory) != 1 || ctx.Inventory[0].Identifier != "gcp-cloudrun/project-a/europe-west2/billing-api" {
		t.Fatalf("inventory = %v", ctx.Inventory)
	}
	if len(ctx.Subjects) != 2 || ctx.Subjects[1].Identifier != ctx.Inventory[0].Identifier {
		t.Fatalf("subjects = %v, want the component and the service's inventory item", ctx.Subjects)
	}
}
