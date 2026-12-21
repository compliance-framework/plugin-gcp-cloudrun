package main

import (
	"github.com/compliance-framework/agent/runner/proto"
	"github.com/compliance-framework/plugin-gcp-cloudrun/internal"
)

func buildSubjectTemplates() []*proto.SubjectTemplate {
	return []*proto.SubjectTemplate{
		{
			Name:                "gcp-cloudrun-service",
			Type:                proto.SubjectType_SUBJECT_TYPE_COMPONENT,
			TitleTemplate:       `GCP Cloud Run service {{ .service_name }} in {{ .project_id }} ({{ .location }})`,
			DescriptionTemplate: `Google Cloud Run service {{ .service_name }} in GCP project {{ .project_id }}, location {{ .location }}.`,
			PurposeTemplate:     "Represents a Google Cloud Run service evaluated for serverless compliance posture.",
			IdentityLabelKeys:   []string{"provider", "resource_name"},
			SelectorLabels:      selectorLabelsForType(internal.ServiceResourceType),
			LabelSchema: labelSchema(
				label("provider", "Cloud provider for the evaluated resource"),
				label("type", "GCP Cloud Run plugin resource type"),
				label("resource_name", "Full resource name of the service: projects/{project}/locations/{location}/services/{service}"),
				label("service_name", "Cloud Run service name"),
				label("project_id", "GCP project containing the service"),
				label("location", "Cloud Run region of the service"),
			),
		},
	}
}

func selectorLabelsForType(resourceType string) []*proto.SubjectLabelSelector {
	return []*proto.SubjectLabelSelector{
		{
			Key:   "type",
			Value: resourceType,
		},
	}
}

func label(key string, description string) *proto.SubjectLabelSchema {
	return &proto.SubjectLabelSchema{
		Key:         key,
		Description: description,
	}
}

func labelSchema(labels ...*proto.SubjectLabelSchema) []*proto.SubjectLabelSchema {
	return labels
}
