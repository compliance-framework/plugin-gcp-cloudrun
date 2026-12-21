package internal

import (
	"fmt"

	"github.com/compliance-framework/agent/runner/proto"
)

const cloudRunComponentIdentifier = "common-components/google-cloud-run"

// ServiceResourceType is the value of the "type" label on every piece of
// Cloud Run service evidence.
const ServiceResourceType = "cloudrun-service"

type ServiceEvidenceContext struct {
	Labels     map[string]string
	Components []*proto.Component
	Inventory  []*proto.InventoryItem
	Subjects   []*proto.Subject
}

// BuildServiceEvidenceContext builds the labels, component, inventory item and
// subjects attached to every piece of evidence for one service. Extra labels
// from the plugin's policy_labels config are added, but never override the
// service's own identity labels.
func BuildServiceEvidenceContext(service ServiceResource, extraLabels map[string]string) ServiceEvidenceContext {
	labels := MergeMaps(extraLabels, map[string]string{
		"provider":      "gcp",
		"type":          ServiceResourceType,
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
			Description: "Google Cloud Run runs containers as managed, autoscaled services in Google Cloud.",
			Purpose:     "To run containerized services evaluated for serverless compliance posture.",
		},
	}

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

	return ServiceEvidenceContext{
		Labels:     labels,
		Components: components,
		Inventory:  inventory,
		Subjects:   subjects,
	}
}

func EvaluateServicePolicies(deps EvaluationDependencies, policyPaths []string, services []ServiceDataset, extraLabels map[string]string) ResourceEvaluationErrors {
	return evaluateResources(
		deps,
		policyPaths,
		services,
		func(service ServiceDataset) ResourceEvidenceContext {
			serviceCtx := BuildServiceEvidenceContext(service.Service, extraLabels)
			return newResourceEvidenceContext(serviceCtx.Labels, serviceCtx.Subjects, serviceCtx.Components, serviceCtx.Inventory)
		},
		func(service ServiceDataset) (interface{}, error) {
			return BuildServicePolicyInput(service)
		},
		func(service ServiceDataset, err error) {
			deps.Logger.Error("unable to build service policy input", "resource_name", service.Service.ResourceName, "error", err)
		},
		func(evidences []*proto.Evidence, service ServiceDataset) {
			PrefixEvidenceTitles(evidences, ServiceDisplayName(service))
		},
	)
}
