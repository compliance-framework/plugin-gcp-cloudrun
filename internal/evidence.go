package internal

import (
	"fmt"

	"github.com/compliance-framework/agent/runner/proto"
)

const cloudRunComponentIdentifier = "common-components/google-cloud-run"

// ResourceEvidenceContext is what every piece of evidence for one resource
// carries besides the policy result.
type ResourceEvidenceContext struct {
	Labels     map[string]string
	Components []*proto.Component
	Inventory  []*proto.InventoryItem
	Subjects   []*proto.Subject
}

// OriginActors are the tools that produced the evidence.
func OriginActors() []*proto.OriginActor {
	return []*proto.OriginActor{
		{
			Title: "The Continuous Compliance Framework",
			Type:  "assessment-platform",
			Links: []*proto.Link{
				{
					Href: "https://compliance-framework.github.io/docs/",
					Rel:  StringAddressed("reference"),
					Text: StringAddressed("The Continuous Compliance Framework"),
				},
			},
		},
		{
			Title: "Continuous Compliance Framework - GCP Cloud Run Plugin",
			Type:  "tool",
			Links: []*proto.Link{
				{
					Href: "https://github.com/compliance-framework/plugin-gcp-cloudrun",
					Rel:  StringAddressed("reference"),
					Text: StringAddressed("The Continuous Compliance Framework GCP Cloud Run Plugin"),
				},
			},
		},
	}
}

// BuildServiceEvidenceContext builds the labels, component, inventory item and
// subjects attached to every piece of evidence for one service. Extra labels
// from the plugin's policy_labels config are added, but never override the
// service's own identity labels.
func BuildServiceEvidenceContext(service ServiceResource, extraLabels map[string]string) ResourceEvidenceContext {
	labels := MergeMaps(extraLabels, map[string]string{
		"provider":      "gcp",
		"type":          "cloudrun-service",
		"resource_name": service.ResourceName,
		"service_name":  service.Name,
		"project_id":    service.ProjectID,
		"location":      service.Location,
	})

	components := []*proto.Component{
		{
			Identifier:  cloudRunComponentIdentifier,
			Type:        "service",
			Title:       "Google Cloud Run",
			Description: "Google Cloud Run runs containers on managed, serverless infrastructure in Google Cloud.",
			Purpose:     "To run containerized services evaluated for compliance posture.",
		},
	}

	// Service names are only unique within a project and location.
	inventoryID := fmt.Sprintf("gcp-cloudrun/%s/%s/%s", service.ProjectID, service.Location, service.Name)
	inventory := []*proto.InventoryItem{
		{
			Identifier:  inventoryID,
			Type:        "service",
			Title:       fmt.Sprintf("Cloud Run service [%s]", service.Name),
			Description: fmt.Sprintf("Cloud Run service %s in project %s, location %s.", service.Name, service.ProjectID, service.Location),
			Props: []*proto.Property{
				{Name: "service-name", Value: service.Name},
				{Name: "project-id", Value: service.ProjectID},
				{Name: "location", Value: service.Location},
				{Name: "resource-name", Value: service.ResourceName},
			},
			ImplementedComponents: []*proto.InventoryItemImplementedComponent{
				{Identifier: cloudRunComponentIdentifier},
			},
		},
	}

	subjects := []*proto.Subject{
		{
			Type:       proto.SubjectType_SUBJECT_TYPE_COMPONENT,
			Identifier: cloudRunComponentIdentifier,
		},
		{
			Type:       proto.SubjectType_SUBJECT_TYPE_INVENTORY_ITEM,
			Identifier: inventoryID,
		},
	}

	return ResourceEvidenceContext{
		Labels:     labels,
		Components: components,
		Inventory:  inventory,
		Subjects:   subjects,
	}
}
