package internal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/go-hclog"
	run "google.golang.org/api/run/v2"
)

// The structs below are the policy input. The agent uploads the whole input
// with the evidence, so they hold only the fields the policies need, never the
// raw API resource. Every key is always present: the bundle relies on it.

// ServiceDataset is the policy input for one Cloud Run service.
type ServiceDataset struct {
	Service ServiceResource      `json:"service"`
	Context ServicePolicyContext `json:"service_context"`
}

// ServiceResource is the service's identity and metadata.
type ServiceResource struct {
	Name           string `json:"name"`
	ProjectID      string `json:"project_id"`
	Location       string `json:"location"`
	ResourceName   string `json:"resource_name"`
	UID            string `json:"uid"`
	FunctionalType string `json:"functional_type"`
}

type ServicePolicyContext struct {
	Current ServiceCurrent    `json:"current"`
	Labels  map[string]string `json:"labels"`
}

// ServiceCurrent is a flat summary of the service's configuration. Settings
// that are unset stay empty: the policies apply the API's defaults.
type ServiceCurrent struct {
	ResourceName                      string       `json:"resource_name"`
	ServiceName                       string       `json:"service_name"`
	ProjectID                         string       `json:"project_id"`
	Location                          string       `json:"location"`
	Ingress                           string       `json:"ingress"`
	InvokerIAMDisabled                bool         `json:"invoker_iam_disabled"`
	IAMBindings                       []IAMBinding `json:"iam_bindings"`
	ServiceAccount                    string       `json:"service_account"`
	EncryptionKey                     string       `json:"encryption_key"`
	BinaryAuthorizationUseDefault     bool         `json:"binary_authorization_use_default"`
	BinaryAuthorizationPolicy         string       `json:"binary_authorization_policy"`
	BinaryAuthorizationBreakglassUsed bool         `json:"binary_authorization_breakglass_used"`
	VPCAccessConfigured               bool         `json:"vpc_access_configured"`
	VPCEgress                         string       `json:"vpc_egress"`
	EnvVars                           []EnvVar     `json:"env_vars"`
}

// EnvVar says where a container's environment variable gets its value. The
// value itself may be a secret, so it is never included.
type EnvVar struct {
	Container       string `json:"container"`
	Name            string `json:"name"`
	HasLiteralValue bool   `json:"has_literal_value"`
	HasSecretRef    bool   `json:"has_secret_ref"`
}

// CollectServiceDatasets lists the Cloud Run services in each project and reads
// their IAM policies. With no locations given, it covers every location Cloud
// Run offers the project.
//
// A failure for one project, location or service is logged and returned joined
// with the others; everything else is still collected, including what was
// listed before a listing failed. A service whose IAM policy can't be read is
// left out, because without its bindings it would look private.
func CollectServiceDatasets(ctx context.Context, logger hclog.Logger, api CloudRunAPI, projectIDs, locations []string) ([]ServiceDataset, error) {
	datasets := make([]ServiceDataset, 0)
	var accumulatedErrors error
	record := func(err error) {
		logger.Error("unable to collect Cloud Run configuration", "error", err)
		accumulatedErrors = errors.Join(accumulatedErrors, err)
	}

	for _, projectID := range projectIDs {
		projectLocations := locations
		if len(projectLocations) == 0 {
			var err error
			projectLocations, err = api.ListLocations(ctx, projectID)
			if err != nil {
				record(fmt.Errorf("list locations in project %s: %w", projectID, err))
			} else if len(projectLocations) == 0 {
				record(fmt.Errorf("list locations in project %s: none returned, so no services were checked", projectID))
			}
		}

		for _, location := range projectLocations {
			services, err := api.ListServices(ctx, projectID, location)
			if err != nil {
				record(fmt.Errorf("list services in project %s, location %s: %w", projectID, location, err))
			}

			for _, service := range services {
				resource, err := newServiceResource(projectID, location, service)
				if err != nil {
					record(fmt.Errorf("read service in project %s, location %s: %w", projectID, location, err))
					continue
				}
				bindings, err := api.ServiceIAMBindings(ctx, resource.ResourceName)
				if err != nil {
					record(fmt.Errorf("read IAM policy for service %s: %w", resource.ResourceName, err))
					continue
				}
				datasets = append(datasets, newServiceDataset(resource, service, bindings))
			}
		}
	}

	return datasets, accumulatedErrors
}

// newServiceResource identifies a service by the project and location it was
// listed under. The name in the API response can hold the project number
// instead of the configured ID, which would start a new evidence stream, so
// only the service ID is taken from it.
func newServiceResource(projectID, location string, service *run.GoogleCloudRunV2Service) (ServiceResource, error) {
	if service == nil {
		return ServiceResource{}, errors.New("the API returned an empty service")
	}
	_, name, found := strings.Cut(service.Name, "/services/")
	if !found || name == "" || strings.Contains(name, "/") {
		return ServiceResource{}, fmt.Errorf("unexpected service name %q", service.Name)
	}
	return ServiceResource{
		Name:           name,
		ProjectID:      projectID,
		Location:       location,
		ResourceName:   fmt.Sprintf("projects/%s/locations/%s/services/%s", projectID, location, name),
		UID:            service.Uid,
		FunctionalType: service.FunctionalType,
	}, nil
}

// newServiceDataset copies the allowed fields of a service into the policy
// input. It makes no API calls.
func newServiceDataset(resource ServiceResource, service *run.GoogleCloudRunV2Service, bindings []IAMBinding) ServiceDataset {
	current := ServiceCurrent{
		ResourceName:       resource.ResourceName,
		ServiceName:        resource.Name,
		ProjectID:          resource.ProjectID,
		Location:           resource.Location,
		Ingress:            service.Ingress,
		InvokerIAMDisabled: service.InvokerIamDisabled,
		// Append to empty slices so that none is [] in the input, not null.
		IAMBindings: append([]IAMBinding{}, bindings...),
		EnvVars:     []EnvVar{},
	}

	if binauthz := service.BinaryAuthorization; binauthz != nil {
		current.BinaryAuthorizationUseDefault = binauthz.UseDefault
		current.BinaryAuthorizationPolicy = binauthz.Policy
		current.BinaryAuthorizationBreakglassUsed = binauthz.BreakglassJustification != ""
	}

	if template := service.Template; template != nil {
		current.ServiceAccount = template.ServiceAccount
		current.EncryptionKey = template.EncryptionKey
		if vpc := template.VpcAccess; vpc != nil {
			current.VPCAccessConfigured = vpc.Connector != "" || len(vpc.NetworkInterfaces) > 0
			current.VPCEgress = vpc.Egress
		}
		current.EnvVars = envVars(template.Containers)
	}

	return ServiceDataset{
		Service: resource,
		Context: ServicePolicyContext{
			Current: current,
			Labels:  MergeMaps(service.Labels),
		},
	}
}

func envVars(containers []*run.GoogleCloudRunV2Container) []EnvVar {
	result := make([]EnvVar, 0)
	for _, container := range containers {
		if container == nil {
			continue
		}
		for _, env := range container.Env {
			if env == nil {
				continue
			}
			result = append(result, EnvVar{
				Container:       container.Name,
				Name:            env.Name,
				HasLiteralValue: env.Value != "",
				HasSecretRef:    env.ValueSource != nil && env.ValueSource.SecretKeyRef != nil,
			})
		}
	}
	return result
}

// BuildServicePolicyInput converts a dataset into the document the policies
// read as input.
func BuildServicePolicyInput(dataset ServiceDataset) (map[string]interface{}, error) {
	data, err := json.Marshal(dataset)
	if err != nil {
		return nil, err
	}
	input := make(map[string]interface{})
	if err := json.Unmarshal(data, &input); err != nil {
		return nil, err
	}
	return input, nil
}
