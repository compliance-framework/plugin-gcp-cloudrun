package main

import "github.com/compliance-framework/agent/runner/proto"

func buildSubjectTemplates() []*proto.SubjectTemplate {
	return []*proto.SubjectTemplate{
		{
			Name:                "gcp-cloudrun-service",
			Type:                proto.SubjectType_SUBJECT_TYPE_COMPONENT,
			TitleTemplate:       `GCP Cloud Run service {{ .service_name }} in {{ .project_id }}/{{ .location }}`,
			DescriptionTemplate: `Google Cloud Run service {{ .service_name }} in GCP project {{ .project_id }}, location {{ .location }}.`,
			PurposeTemplate:     "Represents a Google Cloud Run service evaluated for compliance posture.",
			IdentityLabelKeys:   []string{"provider", "resource_name"},
			// Select on the provider too: a type alone could match another
			// plugin's evidence.
			SelectorLabels: []*proto.SubjectLabelSelector{
				{Key: "provider", Value: "gcp"},
				{Key: "type", Value: "cloudrun-service"},
			},
			LabelSchema: []*proto.SubjectLabelSchema{
				{Key: "provider", Description: "Cloud provider for the evaluated resource"},
				{Key: "type", Description: "GCP Cloud Run plugin resource type"},
				{Key: "resource_name", Description: "Full resource name of the service"},
				{Key: "service_name", Description: "Cloud Run service name"},
				{Key: "project_id", Description: "GCP project containing the service"},
				{Key: "location", Description: "Cloud Run location of the service"},
			},
		},
	}
}
