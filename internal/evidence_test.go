package internal

import (
	"maps"
	"testing"
)

var testService = ServiceResource{
	Name:         "checkout",
	ProjectID:    "project-a",
	Location:     "europe-west1",
	ResourceName: "projects/project-a/locations/europe-west1/services/checkout",
}

// TestServiceEvidenceLabels checks the exact label set: the mapping's identity
// labels plus policy_labels, which can't override an identity label.
func TestServiceEvidenceLabels(t *testing.T) {
	got := BuildServiceEvidenceContext(testService, map[string]string{
		"team":          "platform",
		"resource_name": "should-not-win",
	}).Labels

	want := map[string]string{
		"provider":      "gcp",
		"type":          "cloudrun-service",
		"resource_name": "projects/project-a/locations/europe-west1/services/checkout",
		"service_name":  "checkout",
		"project_id":    "project-a",
		"location":      "europe-west1",
		"team":          "platform",
	}
	if !maps.Equal(got, want) {
		t.Errorf("labels = %v, want %v", got, want)
	}
}

// TestServiceInventoryIsUniquePerLocation checks that the subjects are the
// shared component and the service's inventory item, and that two services with
// the same name in different locations get different items.
func TestServiceInventoryIsUniquePerLocation(t *testing.T) {
	evidence := BuildServiceEvidenceContext(testService, nil)
	if len(evidence.Inventory) != 1 || evidence.Inventory[0].GetIdentifier() != "gcp-cloudrun/project-a/europe-west1/checkout" {
		t.Fatalf("inventory = %v", evidence.Inventory)
	}
	if len(evidence.Subjects) != 2 ||
		evidence.Subjects[0].GetIdentifier() != evidence.Components[0].GetIdentifier() ||
		evidence.Subjects[1].GetIdentifier() != evidence.Inventory[0].GetIdentifier() {
		t.Errorf("subjects = %v, want the component and the inventory item", evidence.Subjects)
	}

	elsewhere := testService
	elsewhere.Location = "us-central1"
	if BuildServiceEvidenceContext(elsewhere, nil).Inventory[0].GetIdentifier() == evidence.Inventory[0].GetIdentifier() {
		t.Error("services in different locations share an inventory item")
	}
}
